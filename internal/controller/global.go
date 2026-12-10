package controller

// A global Valkey is one Valkey Cluster whose nodes run in several
// Kubernetes clusters (members), each with its own operator and its own
// Valkey, joined by the ValkeyGlobal of the same name. See
// docs/design/multi-cluster.md.
//
// An operator only ever manages the pods of its own member. The nodes of
// other members show up in CLUSTER NODES, and are told apart by the hostname
// each node announces, <pod>.<member>.<name>-headless.<ns>.svc.<domain>:
//
//   - a node of another member is never forgotten, promoted or resharded;
//   - a node whose hostname names no member is left alone too, and logged;
//   - only this member's own vanished node IDs are forgotten.
//
// The home member holds every primary and plans the slot space exactly as a
// single-cluster Valkey does, over its own nodes. If a shard's primary has
// moved to another member (a preStop failover with no local replica, say),
// the home fails it back to a local replica before anything else, so it
// never assigns slots that a foreign node owns.
//
// Any other member only adds replicas: it meets the home's seeds and makes
// its pod i a replica of the primary owning shard i % nodes. It never
// assigns slots, so meeting the home can't create conflicting slot owners.
//
// Moving the home is a promotion, ordered by spec.homeEpoch. Each member's
// nodes announce their copy of the spec as cluster-announce-human-nodename,
// <member>/<homeEpoch>/<home>. Valkey gossips it but no command shows a
// peer's, so each operator reads the other members' with CONFIG GET over the
// mesh. A member whose copy is older than an epoch another member announces
// is fenced (SplitHome): it acts as a satellite, so an old home coming back
// never takes its shards back. The new home moves every shard to its own
// nodes, with TAKEOVER for the primaries that are gone, and records the
// epoch as status.promotedEpoch; after that it never takes a shard over
// again until the home moves.

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyglobals,verbs=get;list;watch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyglobals/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=multicluster.x-k8s.io,resources=serviceexports,verbs=get;list;watch;create;update;patch;delete

// globalContext is a member Valkey's view of its ValkeyGlobal.
type globalContext struct {
	spec   hyperv1.ValkeyGlobalSpec
	member string
	// obj is the ValkeyGlobal itself, whose status this cluster's copy
	// reports.
	obj *hyperv1.ValkeyGlobal
	// fenced is true while another member announces a newer home than this
	// copy of the spec (SplitHome): the member then acts as a satellite.
	fenced bool
	// announcedHome is, while fenced, the home the newest announced epoch
	// names when the members announcing it agree, "" when they don't.
	announcedHome string
}

// home reports whether this member acts as the home: the spec names it and
// no member announces a newer, or a conflicting, home.
func (g *globalContext) home() bool {
	return g != nil && g.spec.Home == g.member && !g.fenced
}

// loadBalancer reports whether the members reach each other through a
// LoadBalancer per pod (network LoadBalancer).
func (g *globalContext) loadBalancer() bool {
	return g != nil && g.spec.Network == hyperv1.GlobalNetworkLoadBalancer
}

// spread reports whether the primaries are spread over the members
// (placement Spread).
func (g *globalContext) spread() bool {
	return g != nil && g.spec.Placement == hyperv1.GlobalPlacementSpread
}

// promotes reports whether this member promotes replicas itself (TAKEOVER)
// when a primary vanishes or the home moves: only the home of placement
// Home, which holds every primary, so no election can. With placement
// Spread, Valkey's own election always has a majority to vote.
func (g *globalContext) promotes() bool {
	return g.home() && !g.spread()
}

// shardMember is the member shard i belongs to with placement Spread: the
// i-th member in name order, modulo the member count. Name order, not spec
// order, so that every copy of the spec agrees however it lists them.
func (g *globalContext) shardMember(i int) string {
	names := make([]string, 0, len(g.spec.Members))
	for _, m := range g.spec.Members {
		names = append(names, m.Name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[i%len(names)]
}

// epoch is the spec's homeEpoch, which defaults to 1.
func (g *globalContext) epoch() int64 {
	return max(g.spec.HomeEpoch, 1)
}

// promoting reports whether this member, as the home, has not yet moved
// every shard to its own nodes at the current homeEpoch. Epoch 1 is the
// first home, never a promotion: a home at epoch 1 with nothing recorded (a
// new one, or one upgraded from an operator without promotions) leaves a
// failing foreign primary to Valkey's election as before.
func (g *globalContext) promoting() bool {
	return g.obj != nil && g.epoch() > 1 && g.obj.Status.PromotedEpoch < g.epoch()
}

// effectiveHome is the member the satellites follow: the home the newest
// announcement names while this member is fenced, the spec's otherwise. A
// fenced member whose newest announcements disagree on the home has none:
// "". It never falls back to the spec's, which may name this member.
func (g *globalContext) effectiveHome() string {
	if g.fenced {
		return g.announcedHome
	}
	return g.spec.Home
}

// headlessDomain is the clusterset name of a member's headless Service.
func headlessDomain(valkey *hyperv1.Valkey, member, domain string) string {
	return fmt.Sprintf("%s.%s-headless.%s.svc.%s", member, valkey.Name, valkey.Namespace, domain)
}

// localDomain is the clusterset domain this member's pods announce
// themselves under: a pod's hostname is <pod>.<localDomain>.
func (g *globalContext) localDomain(valkey *hyperv1.Valkey) string {
	return headlessDomain(valkey, g.member, g.spec.ClusterSetDomain)
}

// memberOfHost returns the member a node belongs to, from the hostname it
// announces, or false when the hostname names no member of this Valkey.
func (g *globalContext) memberOfHost(valkey *hyperv1.Valkey, host string) (string, bool) {
	suffix := fmt.Sprintf(".%s-headless.%s.svc.%s", valkey.Name, valkey.Namespace, g.spec.ClusterSetDomain)
	rest, ok := strings.CutSuffix(strings.TrimSuffix(host, "."), suffix)
	if !ok {
		return "", false
	}
	pod, member, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(member, ".") || !strings.HasPrefix(pod, valkey.Name+"-") {
		return "", false
	}
	if !slices.ContainsFunc(g.spec.Members, func(m hyperv1.GlobalMember) bool { return m.Name == member }) {
		return "", false
	}
	return member, true
}

// seeds returns the addresses this member meets to join the home: the
// home's seeds, or its first pod by default.
func (g *globalContext) seeds(valkey *hyperv1.Valkey) []string {
	return g.memberSeeds(valkey, g.effectiveHome())
}

// memberSeeds returns a member's seeds, or its first pod by default.
func (g *globalContext) memberSeeds(valkey *hyperv1.Valkey, member string) []string {
	for _, m := range g.spec.Members {
		if m.Name != member {
			continue
		}
		if len(m.Seeds) > 0 {
			return m.Seeds
		}
		return []string{net.JoinHostPort(
			fmt.Sprintf("%s-0.%s", valkey.Name, headlessDomain(valkey, m.Name, g.spec.ClusterSetDomain)),
			strconv.Itoa(ValkeyPort))}
	}
	return nil
}

// globalMismatch returns why a member Valkey disagrees with its
// ValkeyGlobal, or "" when it doesn't.
func globalMismatch(valkey *hyperv1.Valkey, global *hyperv1.ValkeyGlobal) string {
	member := valkey.Spec.Global.Member
	if !slices.ContainsFunc(global.Spec.Members, func(m hyperv1.GlobalMember) bool { return m.Name == member }) {
		return fmt.Sprintf("member %q is not in ValkeyGlobal %s's spec.members", member, global.Name)
	}
	if valkey.Spec.Shards != global.Spec.Shards {
		return fmt.Sprintf("spec.nodes is %d, ValkeyGlobal %s has shards %d", valkey.Spec.Shards, global.Name, global.Spec.Shards)
	}
	if valkey.Spec.TLS != global.Spec.TLS {
		return fmt.Sprintf("spec.tls is %t, ValkeyGlobal %s has tls %t", valkey.Spec.TLS, global.Name, global.Spec.TLS)
	}
	if valkey.Spec.AnonymousAuth != global.Spec.AnonymousAuth {
		return fmt.Sprintf("spec.anonymousAuth is %t, ValkeyGlobal %s has %t", valkey.Spec.AnonymousAuth, global.Name, global.Spec.AnonymousAuth)
	}
	if !valkey.Spec.AnonymousAuth {
		a, b := valkey.Spec.ServicePassword, global.Spec.ServicePassword
		if a == nil || b == nil || a.Name != b.Name || a.Key != b.Key {
			return fmt.Sprintf("spec.servicePassword must name the Secret and key of ValkeyGlobal %s's servicePassword", global.Name)
		}
	}
	if valkey.Spec.ExternalAccess != nil && valkey.Spec.ExternalAccess.Enabled {
		return "externalAccess is not supported with global"
	}
	return ""
}

// loadGlobal returns the member's view of its ValkeyGlobal, nil for a
// Valkey that is not global, or a not-ready error while the ValkeyGlobal is
// missing or disagrees with the Valkey.
//
// A missing ValkeyGlobal holds the whole reconcile, on purpose, even for a
// member that is already running: without the spec the operator can't tell
// the other members' nodes from strangers, and acting as a single-cluster
// Valkey would forget them and reassign their slots. The running pods keep
// serving; only the operator waits.
func (r *ValkeyReconciler) loadGlobal(ctx context.Context, valkey *hyperv1.Valkey) (*globalContext, error) {
	if valkey.Spec.Global == nil {
		return nil, nil
	}
	global := &hyperv1.ValkeyGlobal{}
	if err := r.Get(ctx, types.NamespacedName{Name: valkey.Name, Namespace: valkey.Namespace}, global); err != nil {
		if apierrors.IsNotFound(err) {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "GlobalMissing", "Validate", "%s",
				fmt.Sprintf("ValkeyGlobal %s/%s is missing: the operator holds this member until it exists", valkey.Namespace, valkey.Name))
			return nil, notReadyf("waiting for ValkeyGlobal %s/%s", valkey.Namespace, valkey.Name)
		}
		return nil, err
	}
	g := &globalContext{spec: global.Spec, member: valkey.Spec.Global.Member, obj: global}
	// Until this reconcile reads the other members' announcements, the last
	// verdict stands: a fenced member stays fenced.
	g.fenced = meta.IsStatusConditionTrue(global.Status.Conditions, hyperv1.GlobalConditionSplitHome)
	why := globalMismatch(valkey, global)
	r.patchGlobalStatus(ctx, g, func(st *hyperv1.ValkeyGlobalStatus) {
		st.Member = g.member
		st.ObservedGeneration = global.Generation
		cond := metav1.Condition{Type: hyperv1.GlobalConditionMemberMismatch, Status: metav1.ConditionFalse,
			Reason: "Matches", Message: "Valkey " + valkey.Name + " matches the ValkeyGlobal"}
		if why != "" {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Mismatch", why
		}
		meta.SetStatusCondition(&st.Conditions, cond)
	})
	if why != "" {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "GlobalMismatch", "Validate", "%s", why)
		return nil, notReadyf("%s", why)
	}
	return g, nil
}

// patchGlobalStatus applies mutate to this cluster's copy of the
// ValkeyGlobal status and patches it when that changed anything. Status is
// reporting only, so a failed patch is logged, not returned: the next
// reconcile writes it again.
func (r *ValkeyReconciler) patchGlobalStatus(ctx context.Context, g *globalContext, mutate func(*hyperv1.ValkeyGlobalStatus)) {
	if g == nil || g.obj == nil {
		return
	}
	before := g.obj.DeepCopy()
	mutate(&g.obj.Status)
	if equality.Semantic.DeepEqual(before.Status, g.obj.Status) {
		return
	}
	if err := r.Status().Patch(ctx, g.obj, client.MergeFrom(before)); err != nil {
		log.FromContext(ctx).Info("failed to update ValkeyGlobal status", "error", err.Error())
	}
}

// memberStatuses reports each member as this cluster sees it: its own
// nodes from the local view, the others' from the peers the local nodes
// list. A member is reachable while any of its nodes is not failing.
func (g *globalContext) memberStatuses(local []*valkeyNode, foreign map[string]*peerInfo, members map[string]string) []hyperv1.GlobalMemberStatus {
	out := make([]hyperv1.GlobalMemberStatus, 0, len(g.spec.Members))
	for _, m := range g.spec.Members {
		st := hyperv1.GlobalMemberStatus{Name: m.Name}
		if m.Name == g.member {
			for _, n := range local {
				st.Nodes++
				if n.isPrimary() && len(n.slots) > 0 {
					st.Primaries++
				}
			}
			st.Reachable = st.Nodes > 0
		} else {
			for id, p := range foreign {
				if members[id] != m.Name {
					continue
				}
				st.Nodes++
				if p.failing() {
					continue
				}
				st.Reachable = true
				if p.isPrimary() && len(p.slots) > 0 {
					st.Primaries++
				}
			}
		}
		out = append(out, st)
	}
	return out
}

// unreachableMembers returns, sorted, the members that status reports
// unreachable or doesn't report at all.
func (g *globalContext) unreachableMembers() []string {
	reachable := map[string]bool{}
	if g.obj != nil {
		for _, m := range g.obj.Status.Members {
			reachable[m.Name] = m.Reachable
		}
	}
	var out []string
	for _, m := range g.spec.Members {
		if !reachable[m.Name] {
			out = append(out, m.Name)
		}
	}
	sort.Strings(out)
	return out
}

// globalCondition sets one condition on this cluster's ValkeyGlobal status.
func (r *ValkeyReconciler) globalCondition(ctx context.Context, g *globalContext, cond metav1.Condition) {
	r.patchGlobalStatus(ctx, g, func(st *hyperv1.ValkeyGlobalStatus) {
		meta.SetStatusCondition(&st.Conditions, cond)
	})
}

// serviceExportGK is the MCS API's ServiceExport. It is handled
// unstructured, in whichever version the API server prefers (v1beta1 with
// Cilium 1.20's MCS-API, v1alpha1 on older implementations), so the
// operator neither depends on the MCS API module nor needs its CRD
// installed.
var serviceExportGK = schema.GroupKind{Group: "multicluster.x-k8s.io", Kind: "ServiceExport"}

// upsertServiceExport exports this member's headless Service to the
// clusterset, so the other members resolve
// <pod>.<member>.<name>-headless.<ns>.svc.<domain>. Without the MCS API it
// reports ServiceExported=False and carries on: seeds given as addresses
// still work.
func (r *ValkeyReconciler) upsertServiceExport(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext) error {
	cond := metav1.Condition{Type: hyperv1.GlobalConditionServiceExported, Status: metav1.ConditionTrue,
		Reason: "Exported", Message: "ServiceExport " + valkey.Name + "-headless exists"}
	defer func() { r.globalCondition(ctx, g, cond) }()

	mapping, err := r.RESTMapper().RESTMapping(serviceExportGK)
	if err != nil {
		if meta.IsNoMatchError(err) {
			cond.Status, cond.Reason = metav1.ConditionFalse, "MCSNotInstalled"
			cond.Message = "the MCS API (ServiceExport) is not installed: give the members' seeds as addresses"
			return nil
		}
		return err
	}
	export := &unstructured.Unstructured{}
	export.SetGroupVersionKind(mapping.GroupVersionKind)
	export.SetName(valkey.Name + "-headless")
	export.SetNamespace(valkey.Namespace)
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, export, func() error {
		export.SetLabels(mergeLabels(export.GetLabels(), labels(valkey)))
		return controllerutil.SetControllerReference(valkey, export, r.Scheme)
	})
	if err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "Failed", err.Error()
		return err
	}
	if op == controllerutil.OperationResultCreated {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("ServiceExport %s/%s-headless is created", valkey.Namespace, valkey.Name))
	}
	return nil
}

// peerInfo is one entry of a node's CLUSTER NODES.
type peerInfo struct {
	id      string
	ip      string
	host    string
	flags   []string
	primary string
	slots   []slotRange
}

func (p *peerInfo) isPrimary() bool { return slices.Contains(p.flags, "master") }

func (p *peerInfo) failing() bool {
	return p.failed() || slices.Contains(p.flags, "fail?")
}

// failed reports a failure the cluster agreed on (fail), not one node's
// suspicion (fail?, PFAIL), which a brief network delay can raise.
func (p *peerInfo) failed() bool { return slices.Contains(p.flags, "fail") }

// hostOf returns the hostname of a CLUSTER NODES address,
// ip:port@cport[,hostname[,aux=value...]], or "".
func hostOf(addr string) string {
	_, rest, ok := strings.Cut(addr, ",")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, ",")
	if strings.Contains(host, "=") {
		return ""
	}
	return host
}

// foreignPeers returns, by ID, the peers the local nodes list that are not
// this member's: other members' nodes, and nodes whose hostname names no
// member (member ""). Handshakes are not listed. A local node's ID is never
// foreign, whatever hostname a peer lists it under: right after a restart a
// peer may not have its hostname yet.
func (g *globalContext) foreignPeers(valkey *hyperv1.Valkey, nodes []*valkeyNode) (map[string]*peerInfo, map[string]string) {
	local := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n.id != "" {
			local[n.id] = true
		}
	}
	peers := map[string]*peerInfo{}
	members := map[string]string{}
	for _, n := range nodes {
		for id, p := range n.peers {
			if local[id] {
				continue
			}
			if _, seen := members[id]; seen {
				continue
			}
			m, ok := g.memberOfHost(valkey, p.host)
			if ok && m == g.member {
				continue
			}
			peers[id] = p
			members[id] = m
		}
	}
	return peers, members
}

// coversAllSlotsWithForeign reports whether the local reachable nodes and
// the other members' primaries own every slot between them, so that a local
// node left out (an unreachable pod being removed) owns none.
func coversAllSlotsWithForeign(nodes []*valkeyNode, foreign map[string]*peerInfo) bool {
	owned := make([]slotRange, 0)
	for _, n := range nodes {
		owned = append(owned, n.slots...)
	}
	for _, p := range foreign {
		if p.isPrimary() {
			owned = append(owned, p.slots...)
		}
	}
	return ownsAll(owned, []slotRange{{0, clusterSlots - 1}})
}

// ownsSlotsInView reports whether any node's CLUSTER NODES shows the node
// id owning slots.
func ownsSlotsInView(nodes []*valkeyNode, id string) bool {
	for _, n := range nodes {
		if p := n.peers[id]; p != nil && len(p.slots) > 0 {
			return true
		}
	}
	return false
}

// checkGlobalVersions refuses nodes older than the global minimum. A node
// whose version is unknown (0) is let through: INFO may just have failed.
func checkGlobalVersions(nodes []*valkeyNode) error {
	for _, n := range nodes {
		if n.majorVersion > 0 && n.majorVersion < hyperv1.GlobalMinMajorVersion {
			return notReadyf("%s runs Valkey %d; a global Valkey needs %d or later",
				n.name, n.majorVersion, hyperv1.GlobalMinMajorVersion)
		}
	}
	return nil
}

// shardOwner returns the primary among peers that owns slot, if any is
// healthy.
func shardOwner(peers map[string]*peerInfo, slot int) *peerInfo {
	for _, p := range peers {
		if !p.isPrimary() || p.failing() {
			continue
		}
		for _, r := range p.slots {
			if r.start <= slot && slot <= r.end {
				return p
			}
		}
	}
	return nil
}

// planSatellite maps each local node to the primary it must replicate: the
// one owning the first slot of shard index % shards. It returns only the
// nodes that must be told, or a not-ready error while a shard has no
// primary yet. A local node that owns slots holds the satellite back: one
// can win an election when a home primary dies, and the home fails the shard
// back, so the satellite waits for that rather than act on it.
func planSatellite(nodes []*valkeyNode, peers map[string]*peerInfo, shards int) (map[*valkeyNode]*peerInfo, error) {
	out := map[*valkeyNode]*peerInfo{}
	for _, n := range nodes {
		if len(n.slots) > 0 {
			return nil, notReadyf("%s owns slots; waiting for the home to fail its shard back", n.name)
		}
		shard := n.index % shards
		want := shardOwner(peers, shardSlotRange(shard, shards).start)
		if want == nil {
			return nil, notReadyf("no primary owns shard %d yet", shard)
		}
		if n.primary != want.id {
			out[n] = want
		}
	}
	return out, nil
}

// homePlan is what the home does about the shards other members' nodes own.
type homePlan struct {
	// back are local synced replicas of healthy foreign primaries, to fail
	// over to (CLUSTER FAILOVER, which the old primary agrees to).
	back []*valkeyNode
	// takeover are local replicas of failing foreign primaries, to promote
	// without them (CLUSTER FAILOVER TAKEOVER). Only during a promotion.
	takeover []*valkeyNode
	// missing are foreign primaries with no local candidate.
	missing []string
	// failing are failing foreign primaries left to Valkey's election,
	// outside a promotion.
	failing []string
	// unknown are healthy foreign primaries whose home epoch can't be read:
	// the home doesn't take a shard from a member that may be newer.
	unknown []string
}

func (p homePlan) empty() bool {
	return len(p.back)+len(p.takeover)+len(p.missing)+len(p.failing)+len(p.unknown) == 0
}

// planHomeForeign decides, for each foreign primary that owns slots, how
// the home gets its shard back. A healthy one goes to the most up-to-date
// synced local replica, once its member's announced epoch is known. A
// failing one can't agree to a FAILOVER: during a promotion its most
// up-to-date local replica takes it over, even with its link down (the
// primary is gone, so that replica is all there is); otherwise it is left to
// Valkey's own election. claims holds the foreign primaries whose epoch was read, an
// empty claim for one that announces none (its operator predates epochs, so
// it can't announce a newer home).
func planHomeForeign(nodes []*valkeyNode, peers map[string]*peerInfo, claims map[string]homeClaim, promoting bool) homePlan {
	var plan homePlan
	ids := make([]string, 0, len(peers))
	for id, p := range peers {
		if p.isPrimary() && len(p.slots) > 0 {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := peers[id]
		failing := p.failing()
		// A primary only suspected down (fail?) whose claim the operator
		// read is reachable: a brief delay between regions, so a plain
		// FAILOVER keeps its writes. One the operator can't read either is
		// treated as gone. It can't wait for fail: with every primary in the
		// home, a dead home never gets past fail?, since FAIL needs a
		// majority of primaries to agree.
		if promoting && failing && !p.failed() {
			if _, ok := claims[id]; ok {
				failing = false
			}
		}
		if failing && !promoting {
			plan.failing = append(plan.failing, p.host)
			continue
		}
		if !failing {
			if _, ok := claims[id]; !ok {
				plan.unknown = append(plan.unknown, p.host)
				continue
			}
		}
		var best *valkeyNode
		for _, n := range nodes {
			if n.primary != id || (!failing && !n.synced) {
				continue
			}
			if best == nil || n.replOffset > best.replOffset ||
				(n.replOffset == best.replOffset && n.index < best.index) {
				best = n
			}
		}
		switch {
		case best == nil:
			plan.missing = append(plan.missing, p.host)
		case failing:
			plan.takeover = append(plan.takeover, best)
		default:
			plan.back = append(plan.back, best)
		}
	}
	return plan
}

// reconcileHomeForeign moves the shards owned by other members to the home.
// It returns nil once no foreign node owns slots, and then records a
// pending promotion as done.
func (r *ValkeyReconciler) reconcileHomeForeign(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, nodes []*valkeyNode, peers map[string]*peerInfo, claims map[string]homeClaim) error {
	promoting := g.promoting()
	plan := planHomeForeign(nodes, peers, claims, promoting)
	promotion := func(status metav1.ConditionStatus, reason, message string) {
		r.globalCondition(ctx, g, metav1.Condition{Type: hyperv1.GlobalConditionPromotion,
			Status: status, Reason: reason, Message: message})
	}
	if plan.empty() {
		if promoting {
			epoch := g.epoch()
			r.patchGlobalStatus(ctx, g, func(st *hyperv1.ValkeyGlobalStatus) { st.PromotedEpoch = epoch })
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Promoted", "Promote", "%s",
				fmt.Sprintf("Member %s is the home at epoch %d: no other member owns slots", g.member, epoch))
		}
		promotion(metav1.ConditionFalse, "Complete",
			fmt.Sprintf("member %s owns every shard at home epoch %d", g.member, g.epoch()))
		return nil
	}
	// A primary of a member that may announce a newer home is not touched.
	if len(plan.unknown) > 0 {
		msg := fmt.Sprintf("primaries %v of another member own slots and their home epoch can't be read", plan.unknown)
		promotion(metav1.ConditionFalse, "UnknownEpoch", msg)
		return notReadyf("%s", msg)
	}
	// A promotion moves every shard or none: half the shards taken over
	// would leave the others' writes split between two regions.
	if promoting && len(plan.missing) > 0 {
		msg := fmt.Sprintf("primaries %v have no reachable replica in member %s", plan.missing, g.member)
		promotion(metav1.ConditionFalse, "ShardWithoutLocalReplica", msg)
		return notReadyf("%s", msg)
	}
	acted := 0
	for _, n := range plan.takeover {
		// An earlier reconcile's TAKEOVER may have promoted the node before
		// gossip shows it: ask the node rather than send it again.
		if role, err := nodeRole(ctx, n); err == nil && role == infoRolePrimary {
			acted++
			continue
		}
		if err := n.client.Do(ctx, n.client.B().ClusterFailover().Takeover().Build()).Error(); err != nil {
			return fmt.Errorf("taking over the shard of %s's primary: %w", n.name, err)
		}
		acted++
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Failover", "Takeover", "%s",
			fmt.Sprintf("%s took over its shard from a failing primary of another member (home epoch %d)", n.name, g.epoch()))
	}
	for _, n := range plan.back {
		if err := n.client.Do(ctx, n.client.B().ClusterFailover().Build()).Error(); err != nil {
			return fmt.Errorf("failing shard back to %s: %w", n.name, err)
		}
		acted++
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
			fmt.Sprintf("Failing the shard of %s back to the home member", n.name))
	}
	if acted > 0 {
		if promoting {
			promotion(metav1.ConditionTrue, "InProgress",
				fmt.Sprintf("moving %d shards to member %s (home epoch %d)", acted, g.member, g.epoch()))
		}
		return notReadyf("waiting for %d shards to move to the home", acted)
	}
	if len(plan.missing) > 0 {
		return notReadyf("primaries %v of another member own slots and have no synced replica here", plan.missing)
	}
	// The home never plans slots that a foreign node still owns.
	return notReadyf("primaries %v of another member own slots and are failing; waiting for an election", plan.failing)
}

// reconcileSatellite joins a non-home member to the cluster and keeps each
// of its nodes replicating its shard's primary.
func (r *ValkeyReconciler) reconcileSatellite(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, nodes []*valkeyNode, peers map[string]*peerInfo) error {
	if len(nodes) == 0 {
		return notReadyf("no local node is reachable")
	}
	known := false
	for _, p := range peers {
		if p.isPrimary() && len(p.slots) > 0 {
			known = true
			break
		}
	}
	if !known {
		return r.meetHome(ctx, valkey, g, nodes)
	}

	plan, err := planSatellite(nodes, peers, int(shardCount(valkey)))
	if err != nil {
		return err
	}
	for n, p := range plan {
		if err := n.client.Do(ctx, n.client.B().ClusterReplicate().NodeId(p.id).Build()).Error(); err != nil {
			return fmt.Errorf("making %s a replica of %s: %w", n.name, p.host, err)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
			fmt.Sprintf("Configured %s as a replica of %s", n.name, p.host))
	}
	return nil
}

// meetHome meets the home's seeds from a local node, for a member that
// knows no primary yet. It always returns a not-ready error: the next
// reconcile sees what gossip brought.
func (r *ValkeyReconciler) meetHome(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, nodes []*valkeyNode) error {
	home := g.effectiveHome()
	switch home {
	case "":
		return notReadyf("member %s is fenced and the newest announcements disagree on the home: not joining any", g.member)
	case g.member:
		return notReadyf("member %s is fenced: the newest announcements name it the home, but its copy of the ValkeyGlobal is stale", g.member)
	}
	return r.meetMember(ctx, valkey, g, nodes, home)
}

// meetMember meets a member's seeds from a local node. It always returns a
// not-ready error: the next reconcile sees what gossip brought.
func (r *ValkeyReconciler) meetMember(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, nodes []*valkeyNode, member string) error {
	logger := log.FromContext(ctx)
	met, known := 0, 0
	n := nodes[0]
	for _, seed := range g.memberSeeds(valkey, member) {
		host, port, err := net.SplitHostPort(seed)
		if err != nil {
			logger.Info("ignoring malformed seed", "seed", seed, "error", err.Error())
			continue
		}
		p, err := strconv.Atoi(port)
		if err != nil {
			logger.Info("ignoring malformed seed", "seed", seed, "error", err.Error())
			continue
		}
		// CLUSTER MEET takes an IP; the operator resolves the seed itself.
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(ips) == 0 {
			logger.Info("seed does not resolve", "seed", seed, "error", fmt.Sprint(err))
			continue
		}
		// MEET on a known address starts a new handshake (a transient
		// extra node), so a seed already known, or mid-handshake, is left
		// to gossip.
		if n.knownIPs[ips[0]] {
			known++
			continue
		}
		if err := n.client.Do(ctx, n.client.B().ClusterMeet().Ip(ips[0]).Port(int64(p)).Build()).Error(); err != nil {
			logger.Info("cluster meet with seed failed", "seed", seed, "error", err.Error())
			continue
		}
		met++
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Meet", "%s",
			fmt.Sprintf("Met seed %s of member %s", seed, member))
	}
	return notReadyf("joining member %s (%d seeds met, %d already known)", member, met, known)
}

// forgetOnForeignTimeout bounds the forgets sent to one node of another
// member, so a dead address that gossip has not flagged yet can't stall the
// reconcile.
const forgetOnForeignTimeout = 5 * time.Second

// forgetOnForeign sends CLUSTER FORGET for this member's removed node IDs to
// the reachable nodes of the other members. A node whose hostname names no
// member is left alone: it is not sent the password. It is best effort: a
// node that can't be reached, or a forget that fails, is logged and retried
// by the next reconcile that still finds the ID.
func (r *ValkeyReconciler) forgetOnForeign(ctx context.Context, valkey *hyperv1.Valkey, foreign map[string]*peerInfo, members map[string]string, stale map[string]bool) {
	logger := log.FromContext(ctx)
	ids := make([]string, 0, len(foreign))
	for id := range foreign {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, pid := range ids {
		p := foreign[pid]
		if p.ip == "" || p.failing() || members[pid] == "" {
			continue
		}
		func() {
			nctx, cancel := context.WithTimeout(ctx, forgetOnForeignTimeout)
			defer cancel()
			vc, err := r.getClient(nctx, valkey, net.JoinHostPort(p.ip, strconv.Itoa(ValkeyPort)))
			if err != nil {
				logger.Info("cannot reach a node of another member to forget removed nodes", "host", p.host, "error", err.Error())
				return
			}
			defer vc.Close()
			for id := range stale {
				if err := vc.Do(nctx, vc.B().ClusterForget().NodeId(id).Build()).Error(); err != nil &&
					!strings.Contains(strings.ToLower(err.Error()), "unknown node") {
					logger.Info("cluster forget on another member failed", "host", p.host, "forget", id, "error", err.Error())
				}
			}
		}()
	}
}

// globalKnownNodesOK checks the cluster_known_nodes each local pod reports.
// The other members' nodes are not counted by this member, so every local
// pod must agree on the total, which must include at least the local pods,
// and for a satellite at least one node of the home.
func globalKnownNodesOK(known []int, local int, home bool) (bool, string) {
	for i, k := range known {
		if k != known[0] {
			return false, fmt.Sprintf("pods disagree on the number of nodes (%d and %d)", known[0], known[i])
		}
	}
	if len(known) == 0 {
		return false, "no pod reported its cluster"
	}
	if known[0] < local || (!home && known[0] == local) {
		return false, fmt.Sprintf("cluster knows %d nodes, this member alone runs %d", known[0], local)
	}
	return true, ""
}

// humanNodenameConfig is the Valkey setting that carries a node's home
// claim. Valkey gossips it (peers keep it in nodes.conf as nodename=) but
// shows it in neither CLUSTER NODES nor CLUSTER SHARDS, so the operators
// read it from the nodes themselves.
const humanNodenameConfig = "cluster-announce-human-nodename"

// homeClaimTimeout bounds reading one node's home claim.
const homeClaimTimeout = 3 * time.Second

// homeClaim is a member's copy of the home assignment, as its nodes
// announce it: <member>/<homeEpoch>/<home>.
type homeClaim struct {
	member string
	epoch  int64
	home   string
}

func (c homeClaim) String() string { return fmt.Sprintf("%s/%d/%s", c.member, c.epoch, c.home) }

// parseHomeClaim parses an announced claim; false for anything else, such
// as the empty value of a node whose operator has not set it yet.
func parseHomeClaim(s string) (homeClaim, bool) {
	parts := strings.Split(s, "/")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return homeClaim{}, false
	}
	epoch, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || epoch < 1 {
		return homeClaim{}, false
	}
	return homeClaim{member: parts[0], epoch: epoch, home: parts[2]}, true
}

// claim is this member's own claim, from its copy of the spec.
func (g *globalContext) claim() homeClaim {
	return homeClaim{member: g.member, epoch: g.epoch(), home: g.spec.Home}
}

// homeVerdict is what the members' claims say about this member's copy of
// the spec.
type homeVerdict struct {
	// epoch is the highest epoch: the spec's or an announced one.
	epoch int64
	// home is the home claimed at that epoch, "" if the claims disagree.
	home string
	// split is true when this copy is older than, or disagrees with,
	// another member's.
	split   bool
	reason  string
	message string
}

// decideHome compares this member's copy of the spec with the claims the
// other members' nodes announce. The newest epoch wins. A member whose copy
// is older, or that disagrees with another about the home at the same
// epoch, must not act as the home: two members failing shards over to
// themselves would bounce every primary between regions, and a home that
// came back after a promotion would take writes it can't keep.
func decideHome(g *globalContext, claims []homeClaim) homeVerdict {
	own := g.claim()
	epoch := own.epoch
	homes := map[string][]string{own.home: {own.member}}
	for _, c := range claims {
		if c.epoch > epoch {
			epoch, homes = c.epoch, map[string][]string{}
		}
		if c.epoch == epoch && !slices.Contains(homes[c.home], c.member) {
			homes[c.home] = append(homes[c.home], c.member)
		}
	}
	names := make([]string, 0, len(homes))
	for h := range homes {
		names = append(names, h)
		sort.Strings(homes[h])
	}
	sort.Strings(names)
	v := homeVerdict{epoch: epoch}
	if len(names) == 1 {
		v.home = names[0]
	}
	switch {
	case epoch > own.epoch:
		v.split, v.reason = true, "StaleSpec"
		claimed := make([]string, 0, len(names))
		for _, h := range names {
			claimed = append(claimed, fmt.Sprintf("%v announce home %s", homes[h], h))
		}
		v.message = fmt.Sprintf("members %s at epoch %d, this copy of the ValkeyGlobal has home %s at epoch %d: "+
			"member %s acts as a satellite until it is updated", strings.Join(claimed, "; "), epoch, own.home, own.epoch, own.member)
	case len(names) > 1:
		v.split, v.reason = true, "ConflictingHome"
		claimed := make([]string, 0, len(names))
		for _, h := range names {
			claimed = append(claimed, fmt.Sprintf("%v say %s", homes[h], h))
		}
		v.message = fmt.Sprintf("members disagree on the home at epoch %d (%s): no member acts as the home until they agree",
			epoch, strings.Join(claimed, "; "))
	default:
		v.reason = "Agreed"
		v.message = fmt.Sprintf("every member that announces epoch %d names home %s", epoch, v.home)
	}
	return v
}

// claimTarget is a node whose claim is read: a known peer of another member,
// or a seed of a member none of whose nodes are known yet.
type claimTarget struct {
	id   string // the peer's node ID, "" for a seed
	addr string // host:port to dial
}

// claimTargets lists the nodes to read claims from. A peer the cluster
// agrees failed (fail) is skipped, and so is one whose hostname names no
// member: it is not sent the password. A peer only suspected down (fail?) is
// read: whether the operator reaches it decides, during a promotion, between
// a plain FAILOVER and TAKEOVER. A member with no healthy known node is read
// through its seeds too, so that a home that lost its nodes.conf still finds
// out it was replaced before it creates slots of its own.
func (g *globalContext) claimTargets(valkey *hyperv1.Valkey, foreign map[string]*peerInfo, members map[string]string) []claimTarget {
	var out []claimTarget
	seen := map[string]bool{}
	ids := make([]string, 0, len(foreign))
	for id := range foreign {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := foreign[id]
		if p.ip == "" || p.failed() || members[id] == "" {
			continue
		}
		if !p.failing() {
			seen[members[id]] = true
		}
		out = append(out, claimTarget{id: id, addr: net.JoinHostPort(p.ip, strconv.Itoa(ValkeyPort))})
	}
	for _, m := range g.spec.Members {
		if m.Name == g.member || seen[m.Name] {
			continue
		}
		for _, seed := range g.memberSeeds(valkey, m.Name) {
			out = append(out, claimTarget{addr: seed})
		}
	}
	return out
}

// reconcileHomeEpoch announces this member's claim on its own nodes, reads
// the other members' claims, and decides whether this member is fenced. It
// returns the claims of the foreign peers that could be read, by node ID.
// Reading is best effort: a member that can't be reached announces nothing,
// which is the case the epoch exists for (a home that is gone).
func (r *ValkeyReconciler) reconcileHomeEpoch(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, local []*valkeyNode, foreign map[string]*peerInfo, members map[string]string) map[string]homeClaim {
	logger := log.FromContext(ctx)
	own := g.claim().String()
	for _, n := range local {
		if err := n.client.Do(ctx, n.client.B().ConfigSet().ParameterValue().
			ParameterValue(humanNodenameConfig, own).Build()).Error(); err != nil {
			logger.Info("failed to announce the home epoch", "node", n.name, "error", err.Error())
		}
	}

	targets := g.claimTargets(valkey, foreign, members)
	read := make([]string, len(targets))
	readOK := make([]bool, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read[i], readOK[i] = r.readHomeClaim(ctx, valkey, t.addr)
		}()
	}
	wg.Wait()

	// A peer that answered with no claim is recorded with an empty one: its
	// operator predates home epochs, so it can't announce a newer home, and
	// the home may fail its shards back as it always did.
	byID := map[string]homeClaim{}
	claims := make([]homeClaim, 0, len(targets))
	for i, t := range targets {
		if !readOK[i] {
			continue
		}
		c, ok := parseHomeClaim(read[i])
		if ok {
			claims = append(claims, c)
		} else if read[i] != "" {
			logger.Info("ignoring a home claim that does not parse", "addr", t.addr, "claim", read[i])
			continue
		}
		if t.id != "" {
			byID[t.id] = c
		}
	}
	// A node whose hostname names no member is never asked (it is not sent
	// the password) and is no member that could announce a home: its shards
	// fail back as they did before home epochs.
	for id, m := range members {
		if m == "" {
			byID[id] = homeClaim{}
		}
	}

	v := decideHome(g, claims)
	g.fenced = v.split
	g.announcedHome = ""
	if v.split {
		g.announcedHome = v.home
	}
	wasSplit := g.obj != nil && meta.IsStatusConditionTrue(g.obj.Status.Conditions, hyperv1.GlobalConditionSplitHome)
	cond := metav1.Condition{Type: hyperv1.GlobalConditionSplitHome, Status: metav1.ConditionFalse,
		Reason: v.reason, Message: v.message}
	if v.split {
		cond.Status = metav1.ConditionTrue
		if !wasSplit {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "SplitHome", "Fence", "%s", v.message)
		}
	} else if wasSplit {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "SplitHome", "Fence", "%s",
			fmt.Sprintf("member %s agrees with the other members on home %s at epoch %d", g.member, v.home, v.epoch))
	}
	r.patchGlobalStatus(ctx, g, func(st *hyperv1.ValkeyGlobalStatus) {
		st.HomeEpoch = v.epoch
		meta.SetStatusCondition(&st.Conditions, cond)
	})
	return byID
}

// readHomeClaim reads the claim one node announces ("" when it announces
// none), and false if the node can't be read. A seed is a host name, which
// the client resolves. homeClaimTimeout bounds the dial too: a member that
// is gone is the case this is read for, and it must not stall the reconcile
// that promotes the home.
func (r *ValkeyReconciler) readHomeClaim(ctx context.Context, valkey *hyperv1.Valkey, addr string) (string, bool) {
	logger := log.FromContext(ctx)
	nctx, cancel := context.WithTimeout(ctx, homeClaimTimeout)
	defer cancel()
	opt, err := r.cachedClientOption(nctx, valkey)
	if err != nil {
		logger.V(1).Info("cannot read the home epoch of a node of another member", "addr", addr, "error", err.Error())
		return "", false
	}
	opt.InitAddress = []string{addr}
	opt.ForceSingleClient = true
	opt.Dialer.Timeout = homeClaimTimeout
	opt.ConnWriteTimeout = homeClaimTimeout
	vc, err := valkeyClient.NewClient(opt)
	if err != nil {
		logger.V(1).Info("cannot read the home epoch of a node of another member", "addr", addr, "error", err.Error())
		return "", false
	}
	defer vc.Close()
	m, err := vc.Do(nctx, vc.B().ConfigGet().Parameter(humanNodenameConfig).Build()).AsStrMap()
	if err != nil {
		logger.V(1).Info("cannot read the home epoch of a node of another member", "addr", addr, "error", err.Error())
		return "", false
	}
	return m[humanNodenameConfig], true
}

// spreadPlan is what one member does with placement Spread.
type spreadPlan struct {
	// failover are local replicas to promote with a plain CLUSTER FAILOVER:
	// the pods their shard belongs on, replicating a healthy primary
	// elsewhere.
	failover []*valkeyNode
	// replicate maps each local node that owns no slots to the primary it
	// should replicate: the one owning shard index % shards.
	replicate map[*valkeyNode]*peerInfo
	// waiting says why a shard is not where it belongs yet.
	waiting []string
}

// clusterPeers is every node a member's nodes know, its own included, by
// ID: the local nodes as peers, plus the other members'.
func clusterPeers(nodes []*valkeyNode, foreign map[string]*peerInfo) map[string]*peerInfo {
	all := make(map[string]*peerInfo, len(nodes)+len(foreign))
	for id, p := range foreign {
		all[id] = p
	}
	for _, n := range nodes {
		if n.id != "" {
			all[n.id] = &peerInfo{id: n.id, ip: n.ip, host: n.name, flags: n.flags, primary: n.primary, slots: n.slots}
		}
	}
	return all
}

// planSpread plans placement Spread for one member. Shard s belongs on pod
// s of member shardMember(s); every other pod replicates shard index %
// shards wherever its primary is. A shard whose primary is elsewhere (an
// election moved it while its member was down, a preStop failover) moves
// back with a plain FAILOVER, which the old primary agrees to, once the pod
// it belongs on is a synced replica of it. Not while fenced: a member whose
// copy of the spec is stale may have the wrong member list, and two members
// that both think a shard is theirs would bounce it between regions. Nor
// from a primary of another member whose claim can't be read: that member
// may hold a newer copy of the spec. A failing primary is left to Valkey's
// election, which a spread placement always has a majority for.
func planSpread(g *globalContext, nodes []*valkeyNode, all map[string]*peerInfo, claims map[string]homeClaim, shards int) spreadPlan {
	plan := spreadPlan{replicate: map[*valkeyNode]*peerInfo{}}
	local := map[string]bool{}
	byIndex := map[int]*valkeyNode{}
	for _, n := range nodes {
		local[n.id] = true
		byIndex[n.index] = n
	}
	owners := make([]*peerInfo, shards)
	for s := 0; s < shards; s++ {
		owners[s] = shardOwner(all, shardSlotRange(s, shards).start)
		if owners[s] == nil {
			plan.waiting = append(plan.waiting, fmt.Sprintf("shard %d has no healthy primary", s))
		}
	}
	for _, n := range nodes {
		if len(n.slots) > 0 {
			continue
		}
		want := owners[n.index%shards]
		if want != nil && n.primary != want.id {
			plan.replicate[n] = want
		}
	}
	if g.fenced {
		return plan
	}
	for s := 0; s < shards; s++ {
		owner, pod := owners[s], byIndex[s]
		if owner == nil || pod == nil || g.shardMember(s) != g.member || owner.id == pod.id {
			continue
		}
		if !local[owner.id] {
			if _, ok := claims[owner.id]; !ok {
				plan.waiting = append(plan.waiting, fmt.Sprintf("shard %d belongs to member %s, but the home epoch of its primary %s can't be read", s, g.member, owner.host))
				continue
			}
		}
		if pod.primary != owner.id || !pod.synced {
			plan.waiting = append(plan.waiting, fmt.Sprintf("shard %d belongs on %s, which is not a synced replica of %s yet", s, pod.name, owner.host))
			continue
		}
		plan.failover = append(plan.failover, pod)
	}
	return plan
}

// reconcileSpread runs one member of placement Spread once the home has
// created the slots: it joins the home if it knows no primary yet, moves
// the shards that belong to it onto its pods, and points every other pod
// at its shard's primary. It returns nil once every shard has a healthy
// primary and no move is pending.
func (r *ValkeyReconciler) reconcileSpread(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext, nodes []*valkeyNode, foreign map[string]*peerInfo, claims map[string]homeClaim) error {
	if len(nodes) == 0 {
		return notReadyf("no local node is reachable")
	}
	all := clusterPeers(nodes, foreign)
	if !slices.ContainsFunc(slices.Collect(maps.Values(all)), func(p *peerInfo) bool { return p.isPrimary() && len(p.slots) > 0 }) {
		return r.meetHome(ctx, valkey, g, nodes)
	}
	plan := planSpread(g, nodes, all, claims, int(shardCount(valkey)))
	for _, n := range plan.failover {
		if err := n.client.Do(ctx, n.client.B().ClusterFailover().Build()).Error(); err != nil {
			return fmt.Errorf("moving the shard of %s back to member %s: %w", n.name, g.member, err)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
			fmt.Sprintf("Moving the shard %s replicates back to it: it belongs to member %s", n.name, g.member))
	}
	if len(plan.failover) > 0 {
		return notReadyf("waiting for %d shards to move to member %s", len(plan.failover), g.member)
	}
	for n, p := range plan.replicate {
		if err := n.client.Do(ctx, n.client.B().ClusterReplicate().NodeId(p.id).Build()).Error(); err != nil {
			return fmt.Errorf("making %s a replica of %s: %w", n.name, p.host, err)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
			fmt.Sprintf("Configured %s as a replica of %s", n.name, p.host))
	}
	if len(plan.waiting) > 0 {
		sort.Strings(plan.waiting)
		return notReadyf("%s", strings.Join(plan.waiting, "; "))
	}
	return nil
}

// foreignOwnsSlots reports whether another member's primary owns slots.
func foreignOwnsSlots(foreign map[string]*peerInfo) bool {
	for _, p := range foreign {
		if p.isPrimary() && len(p.slots) > 0 {
			return true
		}
	}
	return false
}

// memberWithSlots returns the first other member, in name order, one of
// whose seeds reports assigned slots (CLUSTER INFO), or "" when none can be
// reached or none has any. It is read only when this member knows of no
// slot, which a home of placement Spread can't tell apart from a new
// cluster after losing its nodes.conf.
func (r *ValkeyReconciler) memberWithSlots(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext) string {
	names := make([]string, 0, len(g.spec.Members))
	for _, m := range g.spec.Members {
		if m.Name != g.member {
			names = append(names, m.Name)
		}
	}
	sort.Strings(names)
	for _, m := range names {
		for _, seed := range g.memberSeeds(valkey, m) {
			if r.seedHasSlots(ctx, valkey, seed) {
				return m
			}
		}
	}
	return ""
}

// seedHasSlots reports whether the node at addr reports assigned slots.
func (r *ValkeyReconciler) seedHasSlots(ctx context.Context, valkey *hyperv1.Valkey, addr string) bool {
	logger := log.FromContext(ctx)
	nctx, cancel := context.WithTimeout(ctx, homeClaimTimeout)
	defer cancel()
	opt, err := r.cachedClientOption(nctx, valkey)
	if err != nil {
		return false
	}
	opt.InitAddress = []string{addr}
	opt.ForceSingleClient = true
	opt.Dialer.Timeout = homeClaimTimeout
	opt.ConnWriteTimeout = homeClaimTimeout
	vc, err := valkeyClient.NewClient(opt)
	if err != nil {
		logger.V(1).Info("cannot reach a seed of another member", "addr", addr, "error", err.Error())
		return false
	}
	defer vc.Close()
	info, err := vc.Do(nctx, vc.B().ClusterInfo().Build()).ToString()
	if err != nil {
		logger.V(1).Info("cannot read the cluster info of a seed of another member", "addr", addr, "error", err.Error())
		return false
	}
	return clusterSlotsAssigned(info) > 0
}

// clusterSlotsAssigned parses cluster_slots_assigned out of CLUSTER INFO.
func clusterSlotsAssigned(info string) int {
	for _, line := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "cluster_slots_assigned:"); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

// slotsAssigned reports whether any node, local or another member's, owns
// slots: the cluster has been created.
func slotsAssigned(nodes []*valkeyNode, foreign map[string]*peerInfo) bool {
	for _, n := range nodes {
		if len(n.slots) > 0 {
			return true
		}
	}
	for _, p := range foreign {
		if p.isPrimary() && len(p.slots) > 0 {
			return true
		}
	}
	return false
}

// globalLBComponent labels the per-pod Services of network LoadBalancer.
const globalLBComponent = "valkey-global-lb"

// globalLBSelector selects the per-pod LoadBalancer Services of a Valkey.
func globalLBSelector(valkey *hyperv1.Valkey) client.MatchingLabels {
	return componentSelector(valkey, globalLBComponent)
}

// globalLBServiceName is the LoadBalancer Service of pod i.
func globalLBServiceName(valkey *hyperv1.Valkey, i int) string {
	return fmt.Sprintf("%s-global-%d", valkey.Name, i)
}

// globalLBAnnotationsKey records, on a per-pod LoadBalancer Service, the
// annotation keys spec.loadBalancer.annotations set, so that a key removed
// from the spec is removed from the Service too, while annotations other
// controllers add are left alone.
const globalLBAnnotationsKey = "hyperspike.io/global-lb-annotations"

// applyManagedAnnotations sets want on have, removing the keys an earlier
// spec set (recorded under globalLBAnnotationsKey) that want no longer has.
func applyManagedAnnotations(have, want map[string]string) map[string]string {
	if have == nil {
		have = map[string]string{}
	}
	for _, k := range strings.Split(have[globalLBAnnotationsKey], ",") {
		if _, keep := want[k]; k != "" && !keep {
			delete(have, k)
		}
	}
	delete(have, globalLBAnnotationsKey)
	if len(want) == 0 {
		return have
	}
	maps.Copy(have, want)
	keys := slices.Sorted(maps.Keys(want))
	have[globalLBAnnotationsKey] = strings.Join(keys, ",")
	return have
}

// globalLBIndex is the pod index of a per-pod LoadBalancer Service, from its
// name.
func globalLBIndex(valkey *hyperv1.Valkey, name string) (int, bool) {
	i, err := strconv.Atoi(strings.TrimPrefix(name, valkey.Name+"-global-"))
	return i, err == nil && strings.HasPrefix(name, valkey.Name+"-global-")
}

// upsertGlobalLBServices gives every pod (replicas too) its own LoadBalancer
// Service with the client and bus ports. A Service of a pod beyond the
// current size is kept until that pod is gone: during a scale down the pod
// still serves (and is drained) through it, and the other members reach it
// only there. They publish not-ready pods: a node is only Ready once the
// cluster is, which it can't be before the other members reach it.
func (r *ValkeyReconciler) upsertGlobalLBServices(ctx context.Context, valkey *hyperv1.Valkey, g *globalContext) error {
	pods := int(podCount(valkey))
	var annotations map[string]string
	if g.spec.LoadBalancer != nil {
		annotations = g.spec.LoadBalancer.Annotations
	}
	for i := 0; i < pods; i++ {
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: globalLBServiceName(valkey, i), Namespace: valkey.Namespace}}
		op, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
			svc.Labels = mergeLabels(svc.Labels, mergeLabels(labels(valkey), globalLBSelector(valkey)))
			svc.Annotations = applyManagedAnnotations(svc.Annotations, annotations)
			svc.Spec.Type = corev1.ServiceTypeLoadBalancer
			svc.Spec.PublishNotReadyAddresses = true
			svc.Spec.Selector = map[string]string{"statefulset.kubernetes.io/pod-name": fmt.Sprintf("%s-%d", valkey.Name, i)}
			svc.Spec.Ports = mergeServicePorts(svc.Spec.Ports, []corev1.ServicePort{
				{Name: valkeyPortName, Port: ValkeyPort, TargetPort: intstr.FromString(valkeyPortName), Protocol: corev1.ProtocolTCP},
				{Name: valkeyBusPortName, Port: ValkeyPort + 10000, TargetPort: intstr.FromString(valkeyBusPortName), Protocol: corev1.ProtocolTCP},
			})
			return controllerutil.SetControllerReference(valkey, svc, r.Scheme)
		})
		if err != nil {
			return fmt.Errorf("upserting LoadBalancer Service %s: %w", svc.Name, err)
		}
		if op == controllerutil.OperationResultCreated {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
				fmt.Sprintf("LoadBalancer Service %s/%s is created", svc.Namespace, svc.Name))
		}
	}
	list := &corev1.ServiceList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace), globalLBSelector(valkey)); err != nil {
		return err
	}
	for i := range list.Items {
		svc := &list.Items[i]
		idx, ok := globalLBIndex(valkey, svc.Name)
		if !ok || idx < pods {
			continue
		}
		pod := &corev1.Pod{}
		err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: fmt.Sprintf("%s-%d", valkey.Name, idx)}, pod)
		if err == nil {
			continue // still running, or draining: keep its route
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		if err := r.Delete(ctx, svc); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return r.upsertGlobalLBAddresses(ctx, valkey)
}

// globalLBConfigMapName is the ConfigMap that lists each pod's LoadBalancer
// IP, mounted into the pods at globalLBMountPath.
func globalLBConfigMapName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-global-lb"
}

// globalLBMountPath is where a pod finds its LoadBalancer IP, in the file
// named after the pod.
const globalLBMountPath = "/valkey/global-lb"

// upsertGlobalLBAddresses writes each pod's LoadBalancer IP to the ConfigMap
// the pods mount, so that a node that restarts announces its LoadBalancer IP
// from the start, instead of its pod IP until the next reconcile sets
// cluster-announce-ip again.
func (r *ValkeyReconciler) upsertGlobalLBAddresses(ctx context.Context, valkey *hyperv1.Valkey) error {
	ips, err := r.loadBalancerIPs(ctx, valkey)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: globalLBConfigMapName(valkey), Namespace: valkey.Namespace}}
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = mergeLabels(cm.Labels, mergeLabels(labels(valkey), globalLBSelector(valkey)))
		cm.Data = ips
		return controllerutil.SetControllerReference(valkey, cm, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("upserting ConfigMap %s: %w", cm.Name, err)
	}
	return nil
}

// mergeServicePorts returns want, keeping the node ports the API server
// allocated for ports of the same name, so that an update doesn't
// reallocate them.
func mergeServicePorts(have, want []corev1.ServicePort) []corev1.ServicePort {
	for i := range want {
		for _, h := range have {
			if h.Name == want[i].Name {
				want[i].NodePort = h.NodePort
			}
		}
	}
	return want
}

// loadBalancerIPs maps each pod to the address of its LoadBalancer
// Service, once it has one. A hostname (some clouds give one) is resolved:
// CLUSTER MEET and cluster-announce-ip take an IP.
func (r *ValkeyReconciler) loadBalancerIPs(ctx context.Context, valkey *hyperv1.Valkey) (map[string]string, error) {
	list := &corev1.ServiceList{}
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace), globalLBSelector(valkey)); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, svc := range list.Items {
		pod := svc.Spec.Selector["statefulset.kubernetes.io/pod-name"]
		if pod == "" || len(svc.Status.LoadBalancer.Ingress) == 0 {
			continue
		}
		in := svc.Status.LoadBalancer.Ingress[0]
		switch {
		case in.IP != "":
			out[pod] = in.IP
		case in.Hostname != "":
			ips, err := net.DefaultResolver.LookupHost(ctx, in.Hostname)
			if err == nil && len(ips) > 0 {
				out[pod] = ips[0]
			}
		}
	}
	return out, nil
}

// announceLoadBalancer makes every local node announce its pod's
// LoadBalancer IP, before it meets another member: the other members can't
// reach its pod IP, and the address a node announces is the one gossip
// spreads. A node that restarts reads it from the ConfigMap
// upsertGlobalLBAddresses writes; this covers a node that started before its
// Service had an address. Only the pods of the current size must have one:
// a pod being removed whose Service is already gone is drained as it is.
func (r *ValkeyReconciler) announceLoadBalancer(ctx context.Context, valkey *hyperv1.Valkey, nodes []*valkeyNode) error {
	ips, err := r.loadBalancerIPs(ctx, valkey)
	if err != nil {
		return err
	}
	pods := int(podCount(valkey))
	var missing []string
	for _, n := range nodes {
		if ips[n.name] == "" && n.index < pods {
			missing = append(missing, n.name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return notReadyf("waiting for the LoadBalancer addresses of %v", missing)
	}
	for _, n := range nodes {
		ip := ips[n.name]
		if ip == "" {
			continue
		}
		cur, err := n.client.Do(ctx, n.client.B().ConfigGet().Parameter("*-announce-ip").Build()).AsStrMap()
		if err == nil && cur["cluster-announce-ip"] == ip && cur["replica-announce-ip"] == ip {
			continue
		}
		// replica-announce-ip too: a primary lists its replicas (INFO
		// replication, which the preStop hook picks a replica from) at the
		// address they announce, not the masqueraded one they connect from.
		if err := n.client.Do(ctx, n.client.B().ConfigSet().ParameterValue().
			ParameterValue("cluster-announce-ip", ip).ParameterValue("replica-announce-ip", ip).Build()).Error(); err != nil {
			return fmt.Errorf("announcing %s on %s: %w", ip, n.name, err)
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
			fmt.Sprintf("%s announces its LoadBalancer address %s", n.name, ip))
	}
	return nil
}
