package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// Rotating the password.
//
// valkey-server reads auth.conf only when it starts, so a new password in the
// Valkey's password Secret reaches no running pod by itself. Rewriting
// auth.conf at once would leave every pod on the old password while the
// operator, the probes of restarted pods and the clients moved to the new one.
// So a rotation goes:
//
//  1. Every pod is given the new password next to the old one (ACL SETUSER
//     default >new: the default user may have several), and authenticates to
//     its primary with it (primaryauth). Both passwords now work everywhere.
//  2. auth.conf is rewritten with the new password, and keeps the old one as
//     previous-password. A new revision of it is stamped on the pod template
//     (passwordRevisionAnnotation), which rolls the pods the usual way, one
//     at a time. Each comes back with the new password only.
//  3. A pod that restarts before the kubelet has refreshed its copy of
//     auth.conf comes back with the old password only: until every pod
//     carries the new revision, each reconcile gives the new password to any
//     pod that still lacks it. Then previous-password is dropped.
//
// Until step 1 has reached every pod, auth.conf keeps the old password, and
// the operator, which dials with whatever auth.conf holds (clusterPassword),
// keeps working on it.

// authConfState is what the auth.conf Secret holds.
type authConfState struct {
	found    bool
	password string
	previous string
	revision string
	// internal are the internal users' passwords (see internalusers.go).
	internal resources.InternalPasswords
	// aclRevision is the revision of users.acl, "" while auth.conf defines
	// the users itself (see acl.go).
	aclRevision string
	// aclRotations are until when users keep their previous passwords.
	aclRotations map[string]time.Time
}

// readAuthConf reads the Valkey's auth.conf Secret. A Secret of that name the
// Valkey doesn't control counts as none: upsertAuthConf reports it.
func (r *ValkeyReconciler) readAuthConf(ctx context.Context, valkey *hyperv1.Valkey) (authConfState, error) {
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: resources.AuthConfSecretName(valkey)}, secret)
	if apierrors.IsNotFound(err) {
		return authConfState{}, nil
	}
	if err != nil {
		return authConfState{}, err
	}
	if !metav1.IsControlledBy(secret, valkey) {
		return authConfState{}, nil
	}
	return authConfState{
		found:        true,
		password:     string(secret.Data[resources.AuthConfPasswordKey]),
		previous:     string(secret.Data[resources.AuthConfPreviousKey]),
		revision:     secret.Annotations[resources.PasswordRevisionAnnotation],
		aclRevision:  secret.Annotations[resources.ACLRevisionAnnotation],
		aclRotations: resources.UnmarshalRotations(secret.Data[resources.ACLRotationsKey]),
		internal: resources.InternalPasswords{
			Operator:    string(secret.Data[resources.AuthConfOperatorKey]),
			Replication: string(secret.Data[resources.AuthConfReplicationKey]),
			Exporter:    string(secret.Data[resources.AuthConfExporterKey]),
			Sentinel:    string(secret.Data[resources.AuthConfSentinelKey]),
		},
	}, nil
}

// clusterPassword is the password the pods run with: auth.conf's, or the
// Valkey's own before there is an auth.conf.
func (r *ValkeyReconciler) clusterPassword(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return "", err
	}
	if st.password != "" {
		return st.password, nil
	}
	return r.GetPassword(ctx, valkey)
}

// operatorCredentials are the user and password the operator dials the pods
// with: _operator once the internal users run, or else the default user ("")
// with clusterPassword.
func (r *ValkeyReconciler) operatorCredentials(ctx context.Context, valkey *hyperv1.Valkey) (string, string, error) {
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return "", "", err
	}
	if resources.InternalUsers(valkey) && st.internal.Set() {
		return resources.OperatorUser, st.internal.Operator, nil
	}
	password, err := r.clusterPassword(ctx, valkey)
	return "", password, err
}

// reconcileAuth brings auth.conf, and the running pods, to the password in
// the Valkey's password Secret. It reports whether a rotation is waiting on
// pods it could not reach yet, which the caller requeues.
func (r *ValkeyReconciler) reconcileAuth(ctx context.Context, valkey *hyperv1.Valkey, password string) (bool, error) {
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return false, err
	}
	// The internal users come first: once they run, a rotation leaves
	// replication alone.
	if resources.InternalUsers(valkey) && !st.internal.Set() {
		internal, err := newInternalPasswords(valkey)
		if err != nil {
			return false, err
		}
		if err := r.addInternalUsers(ctx, valkey, internal, password, st.password, st.previous); err != nil {
			return r.rotationWaits(ctx, err)
		}
		st.internal = internal
		if st.found && st.password != "" {
			if err := r.upsertAuthConf(ctx, valkey, st); err != nil {
				return false, err
			}
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "InternalUsers", "Configure", "%s",
				"Every pod runs the _operator, _replication and _exporter users")
		}
	}
	// A Valkey with sentinel whose internal users came before _sentinel's
	// password gets it the same way.
	if resources.Sentinel(valkey) && resources.InternalUsers(valkey) && st.internal.Set() && st.internal.Sentinel == "" {
		pw, err := randString(32)
		if err != nil {
			return false, err
		}
		internal := st.internal
		internal.Sentinel = pw
		if err := r.addInternalUsers(ctx, valkey, internal, password, st.password, st.previous); err != nil {
			return r.rotationWaits(ctx, err)
		}
		st.internal = internal
		if st.found && st.password != "" {
			if err := r.upsertAuthConf(ctx, valkey, st); err != nil {
				return false, err
			}
		}
	}
	switch {
	case !st.found || st.password == "":
		return false, r.upsertAuthConf(ctx, valkey, authConfState{password: password, internal: st.internal})

	case st.password != password:
		if err := r.acceptPassword(ctx, valkey, password, st.password, st.previous); err != nil {
			return r.rotationWaits(ctx, err)
		}
		rev, err := randString(12)
		if err != nil {
			return false, err
		}
		if err := r.upsertAuthConf(ctx, valkey, authConfState{
			password: password, previous: st.password, revision: rev, internal: st.internal,
		}); err != nil {
			return false, err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "PasswordRotated", "Rotate", "%s",
			"Every pod accepts the new password; rolling the pods to drop the old one")
		return false, nil

	case st.previous != "":
		// Rotated: heal any pod that restarted from a stale auth.conf, until
		// every pod has started from the new one.
		if err := r.acceptPassword(ctx, valkey, password, st.previous); err != nil {
			return r.rotationWaits(ctx, err)
		}
		done, err := r.podsOnPasswordRevision(ctx, valkey, st.revision)
		if err != nil {
			return false, err
		}
		if !done {
			// As it is, with the ValkeyUsers as they are now.
			return false, r.upsertAuthConf(ctx, valkey, st)
		}
		return false, r.upsertAuthConf(ctx, valkey, authConfState{password: password, revision: st.revision, internal: st.internal})

	default:
		return false, r.upsertAuthConf(ctx, valkey, st)
	}
}

// rotationWaits turns a pod that can't be reached yet into a requeue: the
// cluster keeps running on the password auth.conf holds meanwhile.
func (r *ValkeyReconciler) rotationWaits(ctx context.Context, err error) (bool, error) {
	if !errors.Is(err, errClusterNotReady) {
		return false, err
	}
	log.FromContext(ctx).V(1).Info("password rotation waiting for the pods", "reason", err.Error())
	markProgressing(ctx, "RotatingPassword", err.Error())
	return true, nil
}

// valkeyPods are the Valkey's server pods, the surge pods of a rollout
// included, that are not being deleted.
func (r *ValkeyReconciler) valkeyPods(ctx context.Context, valkey *hyperv1.Valkey) ([]corev1.Pod, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(instanceLabels(valkey))); err != nil {
		return nil, fmt.Errorf("listing the pods: %w", err)
	}
	out := make([]corev1.Pod, 0, len(pods.Items))
	for _, p := range pods.Items {
		c := p.Labels["app.kubernetes.io/component"]
		if (c != resources.Valkey && c != resources.ValkeySurge) || p.DeletionTimestamp != nil {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// acceptPassword makes every pod accept password, dialling each with
// whichever of password and others it takes, and has each authenticate to
// its primary with it. A pod that can't be reached yet is errClusterNotReady.
//
// Every pod is given the password before any authenticates with it: a
// replica that reconnects in between must find its primary taking it.
func (r *ValkeyReconciler) acceptPassword(ctx context.Context, valkey *hyperv1.Valkey, password string, others ...string) error {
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
		vc, err := r.dialWithAny(ctx, valkey, addr, append([]string{password}, others...))
		if err != nil {
			return unreachable(pod.Name, fmt.Errorf("dialling %s: %w", pod.Name, err))
		}
		clients = append(clients, vc)
		if err := vc.Do(ctx, vc.B().AclSetuser().Username("default").Rule(">"+password).Build()).Error(); err != nil {
			return unreachable(pod.Name, fmt.Errorf("adding the new password on %s: %w", pod.Name, err))
		}
	}
	if st, err := r.readAuthConf(ctx, valkey); err != nil {
		return err
	} else if st.internal.Set() {
		// Replicas authenticate as _replication, which a rotation leaves
		// alone.
		return nil
	}
	for i, vc := range clients {
		if err := vc.Do(ctx, vc.B().ConfigSet().ParameterValue().ParameterValue("primaryauth", password).Build()).Error(); err != nil {
			return unreachable(pods[i].Name, fmt.Errorf("setting primaryauth on %s: %w", pods[i].Name, err))
		}
	}
	return nil
}

// dialWithAny connects to addr with the first of passwords the server
// takes.
func (r *ValkeyReconciler) dialWithAny(ctx context.Context, valkey *hyperv1.Valkey, addr string, passwords []string) (valkeyClient.Client, error) {
	base, err := r.cachedClientOption(ctx, valkey)
	if err != nil {
		return nil, err
	}
	var lastErr error
	tried := map[string]bool{}
	for _, pw := range passwords {
		if pw == "" || tried[pw] {
			continue
		}
		tried[pw] = true
		opt := copyClientOption(base)
		opt.Username, opt.Password = "", pw
		opt.InitAddress = []string{addr}
		opt.ForceSingleClient = true
		vc, err := valkeyClient.NewClient(opt)
		if err == nil {
			err = vc.Do(ctx, vc.B().Ping().Build()).Error()
			if err == nil {
				return vc, nil
			}
			vc.Close()
		}
		if !wrongPassword(err) {
			return nil, err
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no password to dial with")
	}
	return nil, lastErr
}

// wrongPassword reports whether the server refused the password.
func wrongPassword(err error) bool {
	return err != nil && strings.Contains(err.Error(), "WRONGPASS")
}

// podsOnPasswordRevision reports whether every pod started from the pod
// template of the given auth.conf revision.
func (r *ValkeyReconciler) podsOnPasswordRevision(ctx context.Context, valkey *hyperv1.Valkey, revision string) (bool, error) {
	pods, err := r.valkeyPods(ctx, valkey)
	if err != nil {
		return false, err
	}
	for _, p := range pods {
		if p.Annotations[resources.PasswordRevisionAnnotation] != revision {
			return false, nil
		}
	}
	return true, nil
}
