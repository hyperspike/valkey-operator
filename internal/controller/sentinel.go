/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// A Valkey with sentinel (see internal/resources/sentinel.go) is failed over
// by its Sentinels, not by the operator: the operator writes the Sentinels
// and HAProxy, checks that the servers, the Sentinels and HAProxy agree on
// one primary, and has the Sentinels fail the primary over before a rollout
// replaces its pod. It also has a Sentinel forget the Sentinels and replicas
// that are gone (SENTINEL RESET), as Sentinel never does by itself: after a
// scale down, its majority and its replica count would still include them.

// sentinelPhase writes the Sentinels and HAProxy, once the servers they
// watch and front are written.
func (r *ValkeyReconciler) sentinelPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	if !resources.Sentinel(s.valkey) {
		return ctrl.Result{}, nil
	}
	if err := r.upsertSentinel(ctx, s.valkey); err != nil {
		return waitServing(ctx, "WaitingForSentinelPassword", err)
	}
	return ctrl.Result{}, nil
}

// sentinelSecrets are the passwords the Sentinels and HAProxy are written
// with, all "" with anonymousAuth.
type sentinelSecrets struct {
	// password is the Valkey's, which the Sentinels take from clients.
	password string
	// previous is the Valkey's previous password while a rotation is
	// under way, which the Sentinels accept as long as the servers do.
	previous string
	// sentinel is _sentinel's, which the Sentinels and HAProxy log in as.
	sentinel string
	// exporter is _exporter's, which the exporter beside each Sentinel
	// reads it as.
	exporter string
}

func (r *ValkeyReconciler) sentinelPasswords(ctx context.Context, valkey *hyperv1.Valkey) (sentinelSecrets, error) {
	if valkey.Spec.AnonymousAuth {
		return sentinelSecrets{}, nil
	}
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return sentinelSecrets{}, err
	}
	if st.internal.Sentinel == "" {
		return sentinelSecrets{}, notReadyf("the %s user has no password yet", resources.SentinelUser)
	}
	password, err := r.GetPassword(ctx, valkey)
	if err != nil {
		return sentinelSecrets{}, err
	}
	return sentinelSecrets{password: password, previous: st.previous, sentinel: st.internal.Sentinel, exporter: st.internal.Exporter}, nil
}

func (r *ValkeyReconciler) upsertSentinel(ctx context.Context, valkey *hyperv1.Valkey) error {
	pw, err := r.sentinelPasswords(ctx, valkey)
	if err != nil {
		return err
	}
	// The Sentinels and HAProxy read their config Secrets only when they
	// start: each Secret goes first, and its resourceVersion on the pod
	// template restarts them when it changes.
	confVersion, err := r.applyConfigSecret(ctx, valkey,
		resources.SentinelConfigSecret(valkey, pw.password, pw.previous, pw.sentinel, pw.exporter))
	if err != nil {
		return err
	}
	haproxyVersion, err := r.applyConfigSecret(ctx, valkey, resources.HAProxyConfigSecret(valkey, pw.sentinel))
	if err != nil {
		return err
	}
	objs := []client.Object{
		resources.SentinelService(valkey),
		resources.SentinelHeadlessService(valkey),
		resources.SentinelStatefulSet(valkey, r.GlobalConfig, confVersion),
		resources.SentinelPodDisruptionBudget(valkey),
		resources.ReplicasService(valkey),
		resources.HAProxyDeployment(valkey, haproxyVersion),
		resources.HAProxyPodDisruptionBudget(valkey),
	}
	if valkey.Spec.ServiceMonitor {
		// The Valkey's ServiceMonitor selects them with the servers'.
		objs = append(objs, resources.SentinelMetricsService(valkey), resources.HAProxyMetricsService(valkey))
	}
	for _, obj := range objs {
		if _, err := r.applyChild(ctx, valkey, obj); err != nil {
			return err
		}
	}
	return nil
}

// applyConfigSecret applies secret and returns its resourceVersion, which
// changes only when the apply changed it.
func (r *ValkeyReconciler) applyConfigSecret(ctx context.Context, valkey *hyperv1.Valkey, secret *corev1.Secret) (string, error) {
	if _, err := r.applyChild(ctx, valkey, secret); err != nil {
		return "", err
	}
	// The Secrets are uncached, so this reads the version just applied.
	applied := &metav1.PartialObjectMetadata{}
	applied.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	if err := r.Get(ctx, client.ObjectKeyFromObject(secret), applied); err != nil {
		return "", fmt.Errorf("reading %s back: %w", secret.Name, err)
	}
	return applied.GetResourceVersion(), nil
}

// recordSentinelPrimary writes host, a ServerHost, to the state ConfigMap as
// the last known primary, unless it says so already.
func (r *ValkeyReconciler) recordSentinelPrimary(ctx context.Context, valkey *hyperv1.Valkey, host string) error {
	cm := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: resources.SentinelStateName(valkey)}, cm)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	if err == nil && cm.Data[resources.SentinelStateKey] == host {
		return nil
	}
	if _, err := r.applyChild(ctx, valkey, resources.SentinelStateConfigMap(valkey, host)); err != nil {
		return fmt.Errorf("recording the primary: %w", err)
	}
	log.FromContext(ctx).Info("recorded the primary", "primary", host)
	return nil
}

// hibernateSentinel stops the Sentinels and HAProxy of a hibernating
// Valkey, before the servers, and returns how many Sentinel pods are still
// running: the servers stop only once there are none. With a Sentinel up, a
// primary stopping would be failed over (its preStop hook asks for it) to a
// replica that stops too, and the primary could be any of them on waking.
// Before they stop, the primary they name is recorded, which the servers
// start from when they wake (see replication.sh). sentinelPhase scales the
// Sentinels and HAProxy up again once the Valkey wakes.
func (r *ValkeyReconciler) hibernateSentinel(ctx context.Context, valkey *hyperv1.Valkey) (int, error) {
	if !resources.Sentinel(valkey) {
		return 0, nil
	}
	key := types.NamespacedName{Namespace: valkey.Namespace, Name: resources.SentinelName(valkey)}
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, key, sts); client.IgnoreNotFound(err) != nil {
		return 0, err
	} else if err == nil && ptr.Deref(sts.Spec.Replicas, 1) != 0 {
		if err := r.recordNamedPrimary(ctx, valkey); err != nil {
			return 0, err
		}
		patch := client.MergeFrom(sts.DeepCopy())
		sts.Spec.Replicas = ptr.To[int32](0)
		if err := r.Patch(ctx, sts, patch); err != nil {
			return 0, fmt.Errorf("stopping the Sentinels: %w", err)
		}
	}
	key.Name = resources.HAProxyName(valkey)
	deploy := &appsv1.Deployment{}
	if err := r.Get(ctx, key, deploy); client.IgnoreNotFound(err) != nil {
		return 0, err
	} else if err == nil && ptr.Deref(deploy.Spec.Replicas, 1) != 0 {
		patch := client.MergeFrom(deploy.DeepCopy())
		deploy.Spec.Replicas = ptr.To[int32](0)
		if err := r.Patch(ctx, deploy, patch); err != nil {
			return 0, fmt.Errorf("stopping HAProxy: %w", err)
		}
	}
	list := &corev1.PodList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.ComponentSelector(valkey, resources.ValkeySentinel))); err != nil {
		return 0, fmt.Errorf("listing the Sentinels: %w", err)
	}
	return len(list.Items), nil
}

// recordNamedPrimary records the server a quorum of the Sentinels name as
// the primary. When they don't agree, or don't answer, the record kept is
// the one made while the Valkey was last healthy.
func (r *ValkeyReconciler) recordNamedPrimary(ctx context.Context, valkey *hyperv1.Valkey) error {
	views, err := r.observeSentinels(ctx, valkey)
	if err != nil {
		return err
	}
	defer closeSentinels(views)
	named := map[string]int{}
	for _, v := range views {
		if v.err == nil && v.primary != "" {
			named[v.primary]++
		}
	}
	for host, n := range named {
		if n >= int(resources.SentinelQuorum(valkey)) && slices.ContainsFunc(serverHosts(valkey), func(h string) bool { return h == host }) {
			return r.recordSentinelPrimary(ctx, valkey, host)
		}
	}
	log.FromContext(ctx).Info("no quorum of the Sentinels names a primary; keeping the recorded one", "named", named)
	return nil
}

// serverHosts are every server's ServerHost.
func serverHosts(valkey *hyperv1.Valkey) []string {
	hosts := make([]string, resources.PodCount(valkey))
	for i := range hosts {
		hosts[i] = resources.ServerHost(valkey, i)
	}
	return hosts
}

// sentinelConn is what the operator asks of, and tells, one Sentinel.
type sentinelConn interface {
	// Primary returns the address the Sentinel names as the primary's.
	Primary(ctx context.Context, master string) (string, error)
	// Master returns SENTINEL MASTER's fields.
	Master(ctx context.Context, master string) (map[string]string, error)
	// Failover starts a failover of the primary (SENTINEL FAILOVER).
	Failover(ctx context.Context, master string) error
	// Reset has the Sentinel forget the replicas and Sentinels it knows,
	// and find the ones there are again (SENTINEL RESET).
	Reset(ctx context.Context, master string) error
	Close()
}

// sentinelDialer returns a connection to the Sentinel at addr.
type sentinelDialer func(ctx context.Context, addr string) (sentinelConn, error)

type sentinelClient struct{ vc valkeyClient.Client }

func (c sentinelClient) Primary(ctx context.Context, master string) (string, error) {
	addr, err := c.vc.Do(ctx, c.vc.B().Arbitrary("SENTINEL", "GET-MASTER-ADDR-BY-NAME").Args(master).Build()).AsStrSlice()
	if err != nil {
		return "", err
	}
	if len(addr) == 0 {
		return "", nil
	}
	return addr[0], nil
}

func (c sentinelClient) Master(ctx context.Context, master string) (map[string]string, error) {
	return c.vc.Do(ctx, c.vc.B().Arbitrary("SENTINEL", "MASTER").Args(master).Build()).AsStrMap()
}

func (c sentinelClient) Failover(ctx context.Context, master string) error {
	return c.vc.Do(ctx, c.vc.B().Arbitrary("SENTINEL", "FAILOVER").Args(master).Build()).Error()
}

func (c sentinelClient) Reset(ctx context.Context, master string) error {
	return c.vc.Do(ctx, c.vc.B().Arbitrary("SENTINEL", "RESET").Args(master).Build()).Error()
}

func (c sentinelClient) Close() { c.vc.Close() }

// dialSentinel connects to the Sentinel at addr as _sentinel, with the TLS
// settings the servers are dialled with.
func (r *ValkeyReconciler) dialSentinel(ctx context.Context, valkey *hyperv1.Valkey, addr string) (sentinelConn, error) {
	if r.sentinelDial != nil {
		return r.sentinelDial(ctx, addr)
	}
	opt, err := r.cachedClientOption(ctx, valkey)
	if err != nil {
		return nil, err
	}
	opt.Username, opt.Password = "", ""
	if !valkey.Spec.AnonymousAuth {
		pw, err := r.sentinelPasswords(ctx, valkey)
		if err != nil {
			return nil, err
		}
		opt.Username, opt.Password = resources.SentinelUser, pw.sentinel
	}
	opt.InitAddress = []string{addr}
	opt.ForceSingleClient = true
	// Sentinel has no CLIENT TRACKING.
	opt.DisableCache = true
	vc, err := valkeyClient.NewClient(opt)
	if err != nil {
		return nil, err
	}
	return sentinelClient{vc}, nil
}

// sentinelView is what one Sentinel reported.
type sentinelView struct {
	pod string
	err error
	// primary is the address it names as the primary's, flags how it finds
	// the primary ("master" when well), and sentinels and replicas how many
	// other Sentinels and replicas it knows.
	primary             string
	flags               string
	sentinels, replicas int
	conn                sentinelConn
}

// observeSentinels asks every Sentinel pod, all at once, what it knows. The
// caller closes the returned views' connections.
func (r *ValkeyReconciler) observeSentinels(ctx context.Context, valkey *hyperv1.Valkey) ([]*sentinelView, error) {
	list := &corev1.PodList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.ComponentSelector(valkey, resources.ValkeySentinel))); err != nil {
		return nil, fmt.Errorf("listing the Sentinels: %w", err)
	}
	master := resources.SentinelMasterName(valkey)
	views := make([]*sentinelView, 0, len(list.Items))
	var wg sync.WaitGroup
	for i := range list.Items {
		p := &list.Items[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		v := &sentinelView{pod: p.Name}
		views = append(views, v)
		if p.Status.PodIP == "" {
			v.err = errors.New("the pod has no IP yet")
			continue
		}
		addr := net.JoinHostPort(p.Status.PodIP, strconv.Itoa(resources.SentinelPort))
		wg.Go(func() {
			conn, err := r.dialSentinel(ctx, valkey, addr)
			if err != nil {
				v.err = err
				return
			}
			v.conn = conn
			if v.primary, v.err = conn.Primary(ctx, master); v.err != nil {
				return
			}
			m, err := conn.Master(ctx, master)
			if err != nil {
				v.err = err
				return
			}
			v.flags = m["flags"]
			v.sentinels, _ = strconv.Atoi(m["num-other-sentinels"])
			v.replicas, _ = strconv.Atoi(m["num-slaves"])
		})
	}
	wg.Wait()
	slices.SortFunc(views, func(a, b *sentinelView) int { return strings.Compare(a.pod, b.pod) })
	return views, nil
}

func closeSentinels(views []*sentinelView) {
	for _, v := range views {
		if v.conn != nil {
			v.conn.Close()
		}
	}
}

// sentinelPrimary returns the server that says it is the primary, or why
// there is not exactly one.
func sentinelPrimary(snap *cluster.Snapshot) (*cluster.Node, string) {
	var primary *cluster.Node
	for _, n := range snap.Nodes {
		if !n.Connected || n.Role != cluster.RolePrimary {
			continue
		}
		if primary != nil {
			return nil, fmt.Sprintf("%s and %s both say they are the primary", primary.Name, n.Name)
		}
		primary = n
	}
	if primary == nil {
		return nil, "no server says it is the primary"
	}
	return primary, ""
}

// sentinelUnhealthy returns why a Valkey with sentinel isn't healthy, or "":
// one server is the primary, every other replicates from it in sync, every
// Sentinel names it and finds it well, knows the other Sentinels and the
// replicas, and an HAProxy pod is Ready (it has the primary to send clients
// to). A Sentinel that knows more Sentinels or replicas than there are is
// reset, one per reconcile.
func (r *ValkeyReconciler) sentinelUnhealthy(ctx context.Context, valkey *hyperv1.Valkey, snap *cluster.Snapshot) (string, error) {
	primary, reason := sentinelPrimary(snap)
	if reason != "" {
		return reason, nil
	}
	host := resources.ServerHost(valkey, primary.Index)
	for _, n := range snap.Nodes {
		switch {
		case n == primary:
		case n.PrimaryHost != host:
			return fmt.Sprintf("%s replicates from %q, not from the primary %s", n.Name, n.PrimaryHost, primary.Name), nil
		case !n.Synced:
			return n.Name + " is not in sync with the primary " + primary.Name, nil
		}
	}

	views, err := r.observeSentinels(ctx, valkey)
	if err != nil {
		return "", err
	}
	defer closeSentinels(views)
	want := int(resources.SentinelReplicas(valkey))
	replicas := int(resources.PodCount(valkey)) - 1
	if len(views) != want {
		return fmt.Sprintf("%d of %d Sentinels run", len(views), want), nil
	}
	var stale *sentinelView
	for _, v := range views {
		switch {
		case v.err != nil:
			return fmt.Sprintf("Sentinel %s unreachable: %v", v.pod, v.err), nil
		case v.primary != host:
			return fmt.Sprintf("Sentinel %s names %q the primary, not %s", v.pod, v.primary, host), nil
		case v.flags != "master":
			return fmt.Sprintf("Sentinel %s finds the primary %s", v.pod, v.flags), nil
		case v.sentinels > want-1 || v.replicas > replicas:
			if stale == nil {
				stale = v
			}
		case v.sentinels < want-1:
			return fmt.Sprintf("Sentinel %s knows %d other Sentinels, not %d", v.pod, v.sentinels, want-1), nil
		case v.replicas < replicas:
			return fmt.Sprintf("Sentinel %s knows %d replicas, not %d", v.pod, v.replicas, replicas), nil
		}
	}
	if stale != nil {
		r.resetSentinel(ctx, valkey, stale)
		return fmt.Sprintf("Sentinel %s knows %d other Sentinels and %d replicas, not %d and %d",
			stale.pod, stale.sentinels, stale.replicas, want-1, replicas), nil
	}

	deploy := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: resources.HAProxyName(valkey)}, deploy); err != nil {
		if apierrors.IsNotFound(err) {
			return "HAProxy is not created yet", nil
		}
		return "", err
	}
	if deploy.Status.ReadyReplicas < 1 {
		return "no HAProxy pod is Ready", nil
	}
	// Every server and Sentinel agrees: the one to start from if they all
	// stop at once.
	return "", r.recordSentinelPrimary(ctx, valkey, host)
}

// sentinelResetWait is how long after a Sentinel is reset the operator waits
// before it resets one again: a reset Sentinel finds the other Sentinels in
// a few seconds and the replicas within ten.
const sentinelResetWait = 30 * time.Second

// sentinelResets times the last SENTINEL RESET of each Valkey.
type sentinelResets struct {
	mu   sync.Mutex
	last map[types.NamespacedName]time.Time
}

// resetSentinel has a Sentinel that knows Sentinels or replicas that are
// gone forget them, unless another was reset just before.
func (r *ValkeyReconciler) resetSentinel(ctx context.Context, valkey *hyperv1.Valkey, v *sentinelView) {
	key := client.ObjectKeyFromObject(valkey)
	r.sentinelResets.mu.Lock()
	if t, ok := r.sentinelResets.last[key]; ok && time.Since(t) < sentinelResetWait {
		r.sentinelResets.mu.Unlock()
		return
	}
	if r.sentinelResets.last == nil {
		r.sentinelResets.last = map[types.NamespacedName]time.Time{}
	}
	r.sentinelResets.last[key] = time.Now()
	r.sentinelResets.mu.Unlock()
	if err := v.conn.Reset(ctx, resources.SentinelMasterName(valkey)); err != nil {
		log.FromContext(ctx).Info("could not reset a Sentinel", "sentinel", v.pod, "error", err.Error())
		return
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "SentinelReset", "Reset", "%s",
		fmt.Sprintf("Sentinel %s knew %d other Sentinels and %d replicas; reset it to forget the ones that are gone",
			v.pod, v.sentinels, v.replicas))
}

// handOffSentinelPrimary makes sure the server with the given ordinal is not
// the primary before a rollout replaces it: a primary with a synced replica
// is failed over by the Sentinels (SENTINEL FAILOVER, which picks the
// replica). It returns why the pod may not be replaced yet, or "".
func (r *ValkeyReconciler) handOffSentinelPrimary(ctx context.Context, valkey *hyperv1.Valkey, idx int) (string, error) {
	snap, err := r.observe(ctx, valkey)
	if err != nil {
		return "", err
	}
	var target *cluster.Node
	for _, n := range snap.Nodes {
		if n.Index == idx {
			target = n
		}
	}
	if target == nil || !target.Connected {
		return resources.PodName(valkey, idx) + " is not reachable", nil
	}
	if target.Role != cluster.RolePrimary {
		r.failovers.clear(valkey)
		return "", nil
	}
	if resources.ReplicaCount(valkey) == 0 {
		// Nothing to hand over to; stepRollout warns about the outage.
		return "", nil
	}
	host := resources.ServerHost(valkey, idx)
	if !slices.ContainsFunc(snap.Nodes, func(n *cluster.Node) bool {
		return n.Connected && n.Synced && n.PrimaryHost == host
	}) {
		return fmt.Sprintf("primary %s has no synced replica to hand over to", target.Name), nil
	}
	if started, ok := r.failovers.get(valkey, target.Name); ok {
		if time.Since(started) < failoverTimeout {
			return fmt.Sprintf("waiting for the Sentinels to fail %s over", target.Name), nil
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "FailoverTimeout", "Rollout", "%s",
			fmt.Sprintf("Sentinel failover of %s did not complete within %s; retrying", target.Name, failoverTimeout))
	}
	views, err := r.observeSentinels(ctx, valkey)
	if err != nil {
		return "", err
	}
	defer closeSentinels(views)
	master := resources.SentinelMasterName(valkey)
	var errs []string
	for _, v := range views {
		if v.err != nil {
			errs = append(errs, v.pod+": "+v.err.Error())
			continue
		}
		err := v.conn.Failover(ctx, master)
		if err != nil && !strings.Contains(err.Error(), "INPROG") {
			errs = append(errs, v.pod+": "+err.Error())
			continue
		}
		sessionFrom(ctx).changed()
		r.failovers.set(valkey, target.Name)
		countFailover(valkey, failoverRollout)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Rollout", "%s",
			fmt.Sprintf("Asked Sentinel %s to fail primary %s over before replacing it", v.pod, target.Name))
		return fmt.Sprintf("waiting for the Sentinels to fail %s over", target.Name), nil
	}
	return fmt.Sprintf("no Sentinel could fail %s over: %s", target.Name, strings.Join(errs, "; ")), nil
}
