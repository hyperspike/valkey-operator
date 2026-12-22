package controller

import (
	"context"
	"fmt"
	"net"
	"strconv"

	valkeyClient "github.com/valkey-io/valkey-go"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// Internal users.
//
// The operator, the replicas and the exporter each authenticate as their own
// user (_operator, _replication, _exporter) instead of sharing the password of
// the default user with the clients. A client's password then grants nothing
// the operator relies on, and the default user can be restricted without
// breaking replication or the operator.
//
// A Valkey from before them gets them live, without a restart:
//
//  1. Every pod is given the users with ACL SETUSER, dialled as the default
//     user, and then has its replication authenticate as _replication. Every
//     pod has the users before any replica uses them.
//  2. auth.conf, which now defines them, is written with their passwords. The
//     operator dials as _operator from then on.
//
// A pod that restarts before the kubelet refreshes its copy of auth.conf
// comes back without them. The operator's dial as _operator fails on it;
// getClient then dials as the default user and gives the pod the users again.
// Its replicas can't authenticate to it until then.
//
// The probes and the preStop hook still use the default user.

// newInternalPasswords generates the internal users' passwords, _sentinel's
// with them for a Valkey with sentinel.
func newInternalPasswords(valkey *hyperv1.Valkey) (resources.InternalPasswords, error) {
	var p resources.InternalPasswords
	pws := []*string{&p.Operator, &p.Replication, &p.Exporter}
	if resources.Sentinel(valkey) {
		pws = append(pws, &p.Sentinel)
	}
	for _, pw := range pws {
		var err error
		if *pw, err = randString(32); err != nil {
			return p, err
		}
	}
	return p, nil
}

// addInternalUsers gives every pod the internal users, dialling each with
// whichever of passwords the default user takes, then has every pod
// replicate as _replication. A pod that can't be reached yet is
// errClusterNotReady.
func (r *ValkeyReconciler) addInternalUsers(ctx context.Context, valkey *hyperv1.Valkey, internal resources.InternalPasswords, passwords ...string) error {
	pods, err := r.valkeyPods(ctx, valkey)
	if err != nil {
		return err
	}
	clients := make([]valkeyClient.Client, 0, len(pods))
	defer func() {
		for _, vc := range clients {
			vc.Close()
		}
	}()
	for _, pod := range pods {
		if pod.Status.PodIP == "" {
			return notReadyf("pod %s has no IP yet", pod.Name)
		}
		addr := net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(resources.ValkeyPort))
		vc, err := r.dialWithAny(ctx, valkey, addr, passwords)
		if err != nil {
			return unreachable(pod.Name, fmt.Errorf("dialling %s: %w", pod.Name, err))
		}
		clients = append(clients, vc)
		if err := setInternalUsers(ctx, vc, internal); err != nil {
			return unreachable(pod.Name, fmt.Errorf("adding the internal users on %s: %w", pod.Name, err))
		}
	}
	for i, vc := range clients {
		if err := replicateAsInternalUser(ctx, vc, internal); err != nil {
			return unreachable(pods[i].Name, fmt.Errorf("replicating as %s on %s: %w", resources.ReplicationUser, pods[i].Name, err))
		}
	}
	return nil
}

// setInternalUsers defines the internal users on one node, as auth.conf does.
func setInternalUsers(ctx context.Context, vc valkeyClient.Client, internal resources.InternalPasswords) error {
	for _, u := range internal.Users() {
		rules := append([]string{"reset", "on", resources.PasswordHash(u.Password)}, u.Rules...)
		if err := vc.Do(ctx, vc.B().AclSetuser().Username(u.Name).Rule(rules...).Build()).Error(); err != nil {
			return fmt.Errorf("ACL SETUSER %s: %w", u.Name, err)
		}
	}
	return nil
}

// replicateAsInternalUser has one node authenticate to its primary as
// _replication.
func replicateAsInternalUser(ctx context.Context, vc valkeyClient.Client, internal resources.InternalPasswords) error {
	return vc.Do(ctx, vc.B().ConfigSet().ParameterValue().
		ParameterValue("primaryuser", resources.ReplicationUser).
		ParameterValue("primaryauth", internal.Replication).Build()).Error()
}

// healInternalUsers dials a node that refused _operator as the default user,
// and gives it the internal users again: it restarted from an auth.conf from
// before them. It returns the client, dialled as the default user.
func (r *ValkeyReconciler) healInternalUsers(ctx context.Context, valkey *hyperv1.Valkey, addr string) (valkeyClient.Client, error) {
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return nil, err
	}
	vc, err := r.dialWithAny(ctx, valkey, addr, []string{st.password, st.previous})
	if err != nil {
		return nil, err
	}
	if err := setInternalUsers(ctx, vc, st.internal); err != nil {
		vc.Close()
		return nil, err
	}
	if err := replicateAsInternalUser(ctx, vc, st.internal); err != nil {
		vc.Close()
		return nil, err
	}
	log.FromContext(ctx).Info("gave the internal users back to a node that restarted without them", "address", addr)
	return vc, nil
}
