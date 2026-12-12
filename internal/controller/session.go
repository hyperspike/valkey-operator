package controller

import (
	"context"
	"fmt"
	"sync"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

// credentialCache keeps the client options (the password and the CA pool)
// for the rest of a reconcile, which dials every pod, often more than once:
// without it each dial read the password Secret, the Certificate and the CA
// Secret again. The reads of a global Valkey's home claims fan out over
// goroutines, so the cache is locked; holding the lock while it is filled
// keeps that to one read too. The lock is a channel so that a caller waiting
// for it still gives up when its own context does (each home-claim read has
// a short timeout of its own).
type credentialCache struct {
	lock chan struct{}
	opt  *valkeyClient.ClientOption
}

type sessionKey struct{}

// session is what one reconcile holds about the Valkey's servers: the
// credentials, one client per address, and what the nodes last reported. It
// ends with the reconcile, so a pod address that another pod is given, or a
// rotated password, never meets an old client.
type session struct {
	credentials credentialCache

	mu      sync.Mutex
	clients map[string]valkeyClient.Client
	// snapshots are the last observations, by the component of the pods
	// observed. A command that changes the cluster drops them.
	snapshots map[string]*cluster.Snapshot
	// dirty is set once anything in this reconcile changed the cluster or
	// its pods, so an earlier reconcile's view of it no longer holds.
	dirty bool
}

func newSession() *session {
	return &session{
		credentials: credentialCache{lock: make(chan struct{}, 1)},
		clients:     map[string]valkeyClient.Client{},
		snapshots:   map[string]*cluster.Snapshot{},
	}
}

// withSession starts a session; the returned function ends it and closes
// its clients.
func withSession(ctx context.Context) (context.Context, func()) {
	s := newSession()
	return context.WithValue(ctx, sessionKey{}, s), s.close
}

// sessionFrom returns the reconcile's session. A step called on its own, as
// in tests, gets one for that call only.
func sessionFrom(ctx context.Context) *session {
	if s, ok := ctx.Value(sessionKey{}).(*session); ok {
		return s
	}
	return newSession()
}

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, vc := range s.clients {
		vc.Close()
	}
	s.clients = map[string]valkeyClient.Client{}
}

// changed drops the snapshots: the cluster, or its pods, are about to
// change.
func (s *session) changed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.snapshots)
	s.dirty = true
}

// wasChanged reports whether this reconcile changed the cluster or its pods.
func (s *session) wasChanged() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dirty
}

func (s *session) client(addr string) valkeyClient.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clients[addr]
}

// keep stores vc for addr, unless another goroutine stored one first, and
// returns the one that stays.
func (s *session) keep(addr string, vc valkeyClient.Client) valkeyClient.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if first, ok := s.clients[addr]; ok {
		vc.Close()
		return first
	}
	s.clients[addr] = vc
	return vc
}

func (s *session) snapshot(component string) *cluster.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshots[component]
}

// getClient returns a client that talks only to the given address. The
// session owns it: callers must not close it. It is never a cluster-mode
// client: those route commands to the endpoints nodes advertise, which can be
// stale (an old pod IP) exactly when the operator has to repair them.
func (r *ValkeyReconciler) getClient(ctx context.Context, valkey *hyperv1.Valkey, address string) (valkeyClient.Client, error) {
	s := sessionFrom(ctx)
	if vc := s.client(address); vc != nil {
		return vc, nil
	}
	opt, err := r.cachedClientOption(ctx, valkey)
	if err != nil {
		return nil, err
	}
	opt.InitAddress = []string{address}
	opt.ForceSingleClient = true
	vc, err := valkeyClient.NewClient(opt)
	if err != nil && opt.Username == resources.OperatorUser && wrongPassword(err) {
		vc, err = r.healInternalUsers(ctx, valkey, address)
	}
	if err != nil {
		return nil, err
	}
	return s.keep(address, vc), nil
}

// observe returns what the Valkey's server pods report, asking them only if
// nothing has changed the cluster since they were last asked in this
// reconcile.
func (r *ValkeyReconciler) observe(ctx context.Context, valkey *hyperv1.Valkey) (*cluster.Snapshot, error) {
	if snap := sessionFrom(ctx).snapshot(resources.Valkey); snap != nil {
		return snap, nil
	}
	return r.observeAfresh(ctx, valkey, resources.Valkey)
}

// observeAfresh asks the pods of one component (the servers or a rollout's
// surge servers) what they know.
func (r *ValkeyReconciler) observeAfresh(ctx context.Context, valkey *hyperv1.Valkey, component string) (*cluster.Snapshot, error) {
	list := &corev1.PodList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.ComponentSelector(valkey, component))); err != nil {
		return nil, fmt.Errorf("listing the pods: %w", err)
	}
	zones := r.hostZones(ctx, list.Items)
	pods := make([]cluster.Pod, 0, len(list.Items))
	for i := range list.Items {
		p := &list.Items[i]
		idx, err := nodeIndex(p)
		if err != nil {
			return nil, err
		}
		pods = append(pods, cluster.Pod{Name: p.Name, Index: idx, IP: p.Status.PodIP, Host: p.Spec.NodeName,
			Zone: zones[p.Spec.NodeName], Terminating: p.DeletionTimestamp != nil})
	}
	s := sessionFrom(ctx)
	dial := r.dial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (cluster.Conn, error) {
			vc, err := r.getClient(ctx, valkey, addr)
			if err != nil {
				return nil, err
			}
			return cluster.NewConn(vc, s.changed), nil
		}
	}
	snap, err := cluster.Observe(ctx, pods, resources.ValkeyPort, valkey.Spec.Standalone, dial)
	if err != nil {
		return nil, err
	}
	for _, n := range snap.Nodes {
		if !n.Connected {
			log.FromContext(ctx).V(1).Info("node does not answer", "node", n.Name, "error", n.Err.Error())
		}
	}
	if component == resources.Valkey {
		recordSlotsAssigned(valkey, snap)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshots[component] = snap
	return snap, nil
}

// cachedClientOption returns clientOption, read once per reconcile. Only a
// success is kept: the Secret or certificate may appear later in the same
// reconcile. Each caller gets its own copy, and its own TLS config.
func (r *ValkeyReconciler) cachedClientOption(ctx context.Context, valkey *hyperv1.Valkey) (valkeyClient.ClientOption, error) {
	c := &sessionFrom(ctx).credentials
	select {
	case c.lock <- struct{}{}:
	case <-ctx.Done():
		return valkeyClient.ClientOption{}, ctx.Err()
	}
	defer func() { <-c.lock }()
	if c.opt != nil {
		return copyClientOption(*c.opt), nil
	}
	opt, err := r.clientOption(ctx, valkey)
	if err != nil {
		return opt, err
	}
	kept := copyClientOption(opt)
	c.opt = &kept
	return opt, nil
}

func copyClientOption(opt valkeyClient.ClientOption) valkeyClient.ClientOption {
	if opt.TLSConfig != nil {
		opt.TLSConfig = opt.TLSConfig.Clone()
	}
	opt.InitAddress = nil
	return opt
}
