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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/google/go-cmp/cmp"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	valkeyClient "github.com/valkey-io/valkey-go"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8svalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/resources"
)

var _ reconcile.Reconciler = &ValkeyReconciler{}

func init() {
	buf := make([]byte, 1)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		panic(fmt.Sprintf("crypto/rand is unavailable: Read() failed %#v", err))
	}
}

func randString(n int) (string, error) {
	const letters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"
	ret := make([]byte, n)
	for i := 0; i < n; i++ {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", err
		}
		ret[i] = letters[num.Int64()]
	}

	return string(ret), nil
}

// ValkeyReconciler reconciles a Valkey object
type ValkeyReconciler struct {
	client.Client
	Recorder     events.EventRecorder
	Scheme       *runtime.Scheme
	GlobalConfig *globalcfg.Config
	// APIReader reads straight from the API server, where the cache could
	// still hold an object the reconcile has already moved past. Unset (in
	// tests), the Client is used.
	APIReader client.Reader

	// zones caches each Kubernetes node's zone label (see hostZones).
	zones zoneCache
	// failovers times the planned failovers of rollouts (see handOffPrimary).
	failovers failoverTracker
	// nodeProbes throttles the status.nodes probes (see refreshNodeStatus).
	nodeProbes nodeProbeTracker
}

// zoneTTL is how long a node's zone label is trusted before it is read again.
const zoneTTL = 10 * time.Minute

// zoneCache remembers node zones across reconciles, so placement doesn't cost
// an API call per host each time. Failed reads are cached too, so a missing
// RBAC rule doesn't turn into a steady stream of requests.
type zoneCache struct {
	mu      sync.Mutex
	entries map[string]zoneEntry
	warned  bool
}

type zoneEntry struct {
	zone    string
	expires time.Time
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys,verbs=get;list;watch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys/finalizers,verbs=update
// +kubebuilder:rbac:groups=cert-manager.io,resources=clusterissuers;issuers,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups="apps",resources=statefulsets;deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=monitoring.coreos.com,resources=servicemonitors,verbs=get;list;watch;create;update;patch;delete

// Reconcile drives the Valkey cluster described by the CR towards its desired
// state: it upserts the supporting Kubernetes resources, then bootstraps and
// balances the Valkey cluster itself.
//
// The status is written once, when the reconcile ends (see status.go).
func (r *ValkeyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	valkey := &hyperv1.Valkey{}
	if err := r.Get(ctx, req.NamespacedName, valkey); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	ctx, tracker := withStatusTracker(ctx, valkey)
	ctx = withCredentialCache(ctx)
	if err := r.validateValkeySpec(valkey); err != nil {
		// Retrying cannot fix a spec: wait for the next edit.
		tracker.invalid = err.Error()
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "InvalidSpec", "Reconcile", "%s", err.Error())
		return r.finishStatus(ctx, valkey, ctrl.Result{}, reconcile.TerminalError(err))
	}
	res, err := r.reconcileValkey(ctx, valkey)
	return r.finishStatus(ctx, valkey, res, err)
}

// reconcileValkey is the body of Reconcile, for a Valkey with a valid spec.
func (r *ValkeyReconciler) reconcileValkey(ctx context.Context, valkey *hyperv1.Valkey) (ctrl.Result, error) { // nolint:gocyclo
	var err error
	// A hibernating Valkey keeps its objects and volumes but runs no pods,
	// so nothing below (which reads from or starts the nodes) may run.
	hibernating, err := r.reconcileHibernation(ctx, valkey)
	if err != nil || hibernating {
		return ctrl.Result{}, err
	}

	// A global member waits for its ValkeyGlobal, and for its spec to agree
	// with it, before it creates anything.
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return r.requeueIfNotReady(ctx, valkey, err)
	}

	// The password, before anything dials the pods or the proxy config,
	// which embeds it, is written: a new CR whose Secret came after the
	// proxy never got past it. A rotation the pods can't all take yet waits
	// (see passwordrotation.go) while the rest of the reconcile goes on.
	rotating := false
	if !valkey.Spec.AnonymousAuth {
		password, err := r.upsertSecret(ctx, valkey, true)
		if err != nil {
			return ctrl.Result{}, err
		}
		if rotating, err = r.reconcileAuth(ctx, valkey, password); err != nil {
			return ctrl.Result{}, err
		}
	}

	// status.persistence must hold the mode the nodes' files are in before
	// valkey.conf is rendered from it or the pods are rolled.
	if err = r.initPersistenceStatus(ctx, valkey); err != nil {
		if errors.Is(err, errClusterNotReady) {
			log.FromContext(ctx).Info("waiting to read the nodes' persistence settings, requeueing", "reason", err.Error())
			markProgressing(ctx, "ReadingPersistence", err.Error())
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	if err = r.upsertConfigMap(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	if err = r.upsertService(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	if err = r.upsertServiceHeadless(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	if err = r.upsertServiceAccount(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	if err = r.reconcileNetworkPolicy(ctx, valkey, global); err != nil {
		return ctrl.Result{}, err
	}
	if global != nil {
		if err = r.upsertServiceExport(ctx, valkey, global); err != nil {
			return ctrl.Result{}, err
		}
	}
	if global.loadBalancer() {
		if err = r.upsertGlobalLBServices(ctx, valkey, global); err != nil {
			return ctrl.Result{}, err
		}
	}
	if valkey.Spec.ServiceMonitor {
		if err = r.upsertServiceMonitor(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
		if err = r.upsertMetricsService(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
	}

	if valkey.Spec.TLS {
		if err = r.upsertCertificate(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
	}

	externalAccess := false
	externalType := ""
	if valkey.Spec.ExternalAccess != nil && valkey.Spec.ExternalAccess.Enabled {
		externalAccess = true
	}
	if externalAccess {
		externalType = valkey.Spec.ExternalAccess.Type
	}
	if externalAccess && externalType == resources.LoadBalancer {
		if err := r.upsertExternalAccessLBSvc(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
	}
	if externalAccess && externalType == "Proxy" {
		if valkey.Spec.TLS {
			if err = r.upsertProxyCertificate(ctx, valkey); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err = r.upsertExternalAccessProxySecret(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
		if err = r.upsertExternalAccessProxySvc(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
		if err = r.upsertExternalAccessProxyDeployment(ctx, valkey); err != nil {
			return ctrl.Result{}, err
		}
	}

	if err = r.upsertPodDisruptionBudget(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	// A standalone server has no cluster to drain, bootstrap or balance.
	standalone := valkey.Spec.Standalone
	// While surge pods exist only the surge rollout runs: the cluster
	// reconcile below would forget the surge nodes, which it doesn't know.
	// Template changes still apply (holdRollout keeps them behind the
	// partition); a shrink waits until the rollout is done.
	if !standalone {
		surging, err := r.surgeInProgress(ctx, valkey)
		if err != nil {
			return ctrl.Result{}, err
		}
		if surging {
			if err := r.reconcileStatefulSet(ctx, valkey, true); err != nil {
				return ctrl.Result{}, err
			}
			res, err := r.reconcileSurge(ctx, valkey)
			// Primaries move to the surge pods and back during the rollout.
			r.refreshNodeStatus(ctx, valkey, true)
			markProgressing(ctx, "RollingOut", "replacing the pods through temporary surge pods")
			return res, err
		}
	}
	// When the cluster shrinks, move every slot (and its keys) off the pods
	// that are about to be removed before the StatefulSet deletes them.
	shrinking, err := r.isShrinking(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	if shrinking && !standalone {
		if err = r.initCluster(ctx, valkey); err != nil {
			// Still roll out unrelated changes (an image fix, say) while the
			// drain waits, or a broken pod could block its own repair.
			if uerr := r.reconcileStatefulSet(ctx, valkey, true); uerr != nil {
				return ctrl.Result{}, uerr
			}
			return r.requeueIfNotReady(ctx, valkey, err)
		}
	}
	if err = r.upsertStatefulSet(ctx, valkey); err != nil {
		return ctrl.Result{}, err
	}
	if !standalone {
		if err = r.initCluster(ctx, valkey); err != nil {
			return r.requeueIfNotReady(ctx, valkey, err)
		}
	}
	// balanceNodes meets new pods and forgets removed ones, so it runs before
	// checkState, which requires the cluster to know exactly the desired nodes.
	// It matches the addresses nodes list against pod IPs, which nodes that
	// announce a LoadBalancer IP are never listed under.
	if !standalone && externalType != resources.LoadBalancer && !global.loadBalancer() {
		if err := r.balanceNodes(ctx, valkey); err != nil {
			return r.requeueIfNotReady(ctx, valkey, err)
		}
	}
	if err = r.checkState(ctx, valkey); err != nil {
		return r.requeueIfNotReady(ctx, valkey, err)
	}
	r.refreshNodeStatus(ctx, valkey, false)
	if !valkey.Status.Ready {
		markProgressing(ctx, "WaitingForHealthy", "waiting for the cluster to become healthy")
		return ctrl.Result{RequeueAfter: time.Second * 5}, nil
	}
	// A held rollout moves one pod further while the cluster is healthy;
	// the rest of the reconcile still runs meanwhile.
	rolling, err := r.advanceRollout(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !standalone && externalAccess && externalType == resources.LoadBalancer {
		// The cluster already serves on its pod addresses, so waiting for
		// the LoadBalancer IPs, or for a pod to announce them on, requeues
		// as Progressing: Available, but not Ready.
		if err := r.setClusterAnnounceIp(ctx, valkey); err != nil {
			if errors.Is(err, errClusterNotReady) {
				log.FromContext(ctx).Info("LoadBalancer IPs not announced yet, requeueing", "reason", err.Error())
				markProgressing(ctx, "AnnouncingLoadBalancerIPs", err.Error())
				return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
			}
			return ctrl.Result{}, err
		}
	}
	// A persistence switch runs on a healthy cluster and does not clear
	// Ready: the cluster keeps serving while it happens.
	if err = r.reconcilePersistence(ctx, valkey); err != nil {
		if errors.Is(err, errClusterNotReady) {
			log.FromContext(ctx).Info("persistence switch in progress, requeueing", "reason", err.Error())
			markProgressing(ctx, "SwitchingPersistence", err.Error())
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	if rolling {
		markProgressing(ctx, "RollingOut", "replacing the pods one at a time")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	if rotating {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}

	// A failover where every pod stays ready raises no event, so a healthy
	// cluster is checked again periodically to keep status.nodes current.
	return ctrl.Result{RequeueAfter: r.nodeStatusRefresh()}, nil
}

// requeueIfNotReady turns transient cluster states into a quiet requeue (and
// clears Ready, so it is never stale while the cluster changes shape) and
// anything else into a reconcile error, which backs off.
func (r *ValkeyReconciler) requeueIfNotReady(ctx context.Context, valkey *hyperv1.Valkey, err error) (ctrl.Result, error) {
	if !errors.Is(err, errClusterNotReady) {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("cluster not ready, requeueing", "reason", err.Error())
	// A cluster that isn't ready is when status.nodes is most useful, so it
	// is refreshed here as well as on the healthy path, but throttled: this
	// path requeues every 5s and the probe dials every pod.
	r.refreshNodeStatus(ctx, valkey, true)
	valkey.Status.Ready = false
	markProgressing(ctx, "ClusterChanging", strings.TrimPrefix(err.Error(), errClusterNotReady.Error()+": "))
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// isShrinking reports whether the desired pod count is below the current one.
func (r *ValkeyReconciler) isShrinking(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	sts := &appsv1.StatefulSet{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sts); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	desired := resources.PodCount(valkey)
	return sts.Spec.Replicas != nil && *sts.Spec.Replicas > desired, nil
}

func (r *ValkeyReconciler) validateValkeySpec(valkey *hyperv1.Valkey) error {
	// The Valkey's Service and pods carry its name, so it must be a DNS-1123
	// label: no dots, at most 63 characters. Checked first, before anything
	// is created: the names of the children rely on it, as
	// resources.AuthConfSecretName does. A leading digit is allowed: a Service can
	// have one where RelaxedServiceNameValidation is on, and elsewhere the
	// Service create reports it, as an error that clears if the gate is
	// turned on.
	if errs := k8svalidation.IsDNS1123Label(valkey.Name); len(errs) > 0 {
		return fmt.Errorf("the name %q cannot name a Service: %s", valkey.Name, strings.Join(errs, "; "))
	}
	if valkey.Spec.Shards < 1 {
		valkey.Spec.Shards = r.GlobalConfig.Nodes
		if valkey.Spec.Shards < 1 {
			return fmt.Errorf("shards must be at least 1, got %d", valkey.Spec.Shards)
		}
	}

	if valkey.Spec.Image == "" {
		valkey.Spec.Image = r.GlobalConfig.ValkeyImage
		if valkey.Spec.Image == "" {
			return fmt.Errorf("valkey image must be specified")
		}
	}

	if valkey.Spec.ExporterImage == "" {
		valkey.Spec.ExporterImage = r.GlobalConfig.SidecarImage
	}

	if valkey.Labels == nil {
		valkey.Labels = map[string]string{}
	}
	return nil
}

func (r *ValkeyReconciler) getCACertificate(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	logger := log.FromContext(ctx)

	cert := &certv1.Certificate{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, cert); err != nil {
		logger.Error(err, "failed to get ca certificate")
		return "", err
	}
	if cert.Status.Conditions == nil {
		return "", nil
	}
	good := false
	for _, cond := range cert.Status.Conditions {
		if cond.Type == certv1.CertificateConditionReady {
			if cond.Status == cmetav1.ConditionTrue {
				good = true
				break
			}
		}
	}
	if !good {
		return "", nil
	}
	tls := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: cert.Spec.SecretName}, tls)
	if err != nil {
		logger.Error(err, "failed to get tls secret")
		return "", err
	}
	return string(tls.Data["ca.crt"]), nil
}

func (r *ValkeyReconciler) checkState(ctx context.Context, valkey *hyperv1.Valkey) error {
	// Every node must agree: right after a scale-down a removed node can
	// linger in some nodes' views while others have already forgotten it.
	expected := int(resources.PodCount(valkey))
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	// The other members' nodes count towards cluster_known_nodes, but this
	// member doesn't run them: the pods must agree on the total instead.
	expectedKnown := expected
	if global != nil {
		expectedKnown = -1
	}
	known := make([]int, 0, expected)
	pods, err := r.getPodIPs(ctx, valkey)
	if err != nil {
		return err
	}
	healthy, reason := len(pods) == expected, fmt.Sprintf("%d of %d pods have an IP", len(pods), expected)
	// Walk the pods in order, so the reason (which ends up in conditions) is
	// the same from one reconcile to the next.
	ips := make([]string, 0, len(pods))
	for ip := range pods {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return pods[ips[i]] < pods[ips[j]] })
	for _, ip := range ips {
		pod := pods[ip]
		if !healthy {
			break
		}
		vClient, err := r.getClient(ctx, valkey, net.JoinHostPort(ip, strconv.Itoa(resources.ValkeyPort)))
		if err != nil {
			healthy, reason = false, fmt.Sprintf("%s unreachable: %v", pod, err)
			break
		}
		if valkey.Spec.Standalone {
			err = vClient.Do(ctx, vClient.B().Ping().Build()).Error()
			vClient.Close()
			if err != nil {
				healthy, reason = false, fmt.Sprintf("%s: ping: %v", pod, err)
			}
			continue
		}
		info, err := vClient.Do(ctx, vClient.B().ClusterInfo().Build()).ToString()
		vClient.Close()
		if err != nil {
			healthy, reason = false, fmt.Sprintf("%s: cluster info: %v", pod, err)
			break
		}
		if ok, why := clusterHealthy(info, expectedKnown); !ok && healthy {
			healthy, reason = false, pod+": "+why
		}
		known = append(known, clusterKnownNodes(info))
	}
	if healthy && global != nil && !valkey.Spec.Standalone {
		healthy, reason = globalKnownNodesOK(known, expected, global.home())
	}
	if global != nil {
		cond := metav1.Condition{Type: hyperv1.GlobalConditionReady, Status: metav1.ConditionTrue,
			Reason: "ClusterOK", Message: "every member is reachable and this member's nodes see a healthy cluster"}
		if !healthy {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NotReady", reason
		} else if down := global.unreachableMembers(); len(down) > 0 {
			// The member's own Valkey stays Ready: its nodes serve. Only the
			// global view is degraded.
			cond.Status, cond.Reason = metav1.ConditionFalse, "MemberUnreachable"
			cond.Message = fmt.Sprintf("members %v are unreachable", down)
		}
		r.globalCondition(ctx, global, cond)
	}
	valkey.Status.Ready = healthy
	if !healthy {
		return notReadyf("%s", reason)
	}
	return nil
}

// clusterHealthy checks CLUSTER INFO output: the cluster must be ok, own every
// slot, and know exactly the expected number of nodes (unless expectedNodes
// is negative).
func clusterHealthy(info string, expectedNodes int) (bool, string) {
	fields := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "txt:")), ":")
		if ok {
			fields[k] = v
		}
	}
	if fields["cluster_state"] != "ok" {
		return false, "cluster_state is " + fields["cluster_state"]
	}
	if fields["cluster_slots_assigned"] != strconv.Itoa(clusterSlots) {
		return false, "only " + fields["cluster_slots_assigned"] + " slots assigned"
	}
	if expectedNodes >= 0 && fields["cluster_known_nodes"] != strconv.Itoa(expectedNodes) {
		return false, fmt.Sprintf("cluster knows %s nodes, expected %d", fields["cluster_known_nodes"], expectedNodes)
	}
	return true, ""
}

// clusterKnownNodes returns CLUSTER INFO's cluster_known_nodes, or -1.
func clusterKnownNodes(info string) int {
	for _, line := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "txt:")), ":")
		if ok && k == "cluster_known_nodes" {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	}
	return -1
}

func (r *ValkeyReconciler) upsertService(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting service")

	svc := resources.ClientService(valkey)
	if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, svc)
	if err != nil {
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Service %s/%s is created", valkey.Namespace, valkey.Name))
	}
	return nil
}

func (r *ValkeyReconciler) upsertConfigMap(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting configmap")

	cm, err := resources.ConfigMap(valkey, persistenceConf(valkey))
	if err != nil {
		logger.Error(err, "failed to render the ConfigMap")
		return err
	}
	if err := controllerutil.SetControllerReference(valkey, cm, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, cm)
	if err != nil {
		logger.Error(err, "failed to apply ConfigMap")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("ConfigMap %s/%s is created", valkey.Namespace, valkey.Name))
	}
	return nil
}

func (r *ValkeyReconciler) GetPassword(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	logger := log.FromContext(ctx)

	if valkey.Spec.ServicePassword != nil {
		return r.getServicePassword(ctx, valkey)
	}

	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, secret); err != nil {
		logger.Error(err, "failed to get secret")
		return "", err
	}
	return string(secret.Data["password"]), nil
}

func (r *ValkeyReconciler) buildCluster(ctx context.Context, valkey *hyperv1.Valkey) (*valkeyCluster, func(), error) {
	nodes, closeNodes, err := r.getClusterNodes(ctx, valkey, resources.SelectorLabels(valkey))
	if err != nil {
		return nil, closeNodes, err
	}
	n := int(resources.ShardCount(valkey))
	shards := make([]*valkeyShard, n)
	for i := 0; i < n; i++ {
		shards[i] = &valkeyShard{
			id:      i,
			slotMin: i * clusterSlots / n,
			slotMax: (i+1)*clusterSlots/n - 1,
			nodes:   make([]*valkeyNode, 0),
		}
	}
	for _, node := range nodes {
		shards[node.shard].nodes = append(shards[node.shard].nodes, node)
	}
	return &valkeyCluster{shards: shards}, closeNodes, nil
}

func (r *ValkeyReconciler) initCluster(ctx context.Context, valkey *hyperv1.Valkey) error { // nolint:gocyclo
	logger := log.FromContext(ctx)

	logger.Info("initializing cluster")

	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}

	cluster, closeClients, err := r.buildCluster(ctx, valkey)
	defer closeClients()
	if err != nil {
		logger.Error(err, "failed to build cluster")
		return err
	}

	// get all connected nodes
	connectedNodes := make([]*valkeyNode, 0)
	for _, shard := range cluster.shards {
		for _, node := range shard.nodes {
			if !node.connected {
				continue
			}
			connectedNodes = append(connectedNodes, node)
		}
	}

	// With LoadBalancer external access the nodes announce the LoadBalancer
	// IPs, so the address a peer is listed under is not its pod IP.
	podIPAddrs := (valkey.Spec.ExternalAccess == nil || !valkey.Spec.ExternalAccess.Enabled ||
		valkey.Spec.ExternalAccess.Type != resources.LoadBalancer) && !global.loadBalancer()
	// A global Valkey on network LoadBalancer: every node announces its
	// LoadBalancer IP before anything meets another member.
	if global.loadBalancer() {
		if err := r.announceLoadBalancer(ctx, valkey, connectedNodes); err != nil {
			return err
		}
	}

	// ensure that all nodes in the cluster are connected to each other
	for _, node := range connectedNodes {
		if !node.connected {
			continue
		}
		for _, peer := range connectedNodes {
			// MEET on an address that is already known still starts a new
			// handshake (a transient extra node), so only meet strangers.
			// Match on the node ID: the address a peer is listed under is the
			// one it announces (a LoadBalancer IP with external access), not
			// necessarily its pod IP. knownIPs still catches a handshake that
			// an earlier MEET to the pod IP started and has not finished.
			//
			// A known peer listed at an old pod IP is met again at its new
			// one: Valkey updates the address of a node it already knows when
			// the handshake reaches it there.
			if node == peer {
				continue
			}
			if node.knownIDs[peer.id] {
				if !podIPAddrs || !staleAddress(node, peer) || node.handshakeIPs[peer.ip] {
					continue
				}
				logger.Info("peer moved, meeting it at its new address", "node", node.name,
					"peer", peer.name, "old", node.peerAddrs[peer.id], "new", peer.ip)
			} else if node.knownIPs[peer.ip] {
				continue
			}
			if err = node.client.Do(ctx,
				node.client.B().ClusterMeet().Ip(peer.ip).Port(int64(peer.port)).Build()).Error(); err != nil {
				logger.Error(err, "failed to cluster meet")
				return err
			}
		}
	}

	// Slot ownership is only changed with a complete view of the cluster.
	// Acting on a partial one (a pod still starting) is how slots used to be
	// reassigned to the wrong nodes and left unowned.
	expectedNodeCount := int(resources.PodCount(valkey))
	allNodes := make([]*valkeyNode, 0, expectedNodeCount)
	unreachableRemoved := make([]string, 0)
	survivors := 0
	for _, shard := range cluster.shards {
		for _, node := range shard.nodes {
			if node.index < expectedNodeCount {
				survivors++
			}
			if node.connected {
				allNodes = append(allNodes, node)
				continue
			}
			if node.index < expectedNodeCount {
				return notReadyf("node %s is not reachable yet", node.name)
			}
			unreachableRemoved = append(unreachableRemoved, node.name)
		}
	}
	if survivors < expectedNodeCount {
		return notReadyf("expected %d nodes, found %d", expectedNodeCount, survivors)
	}
	// A pod that is about to be removed may be left out while it is
	// unreachable (crash-looping, say), but only when the reachable nodes own
	// every slot between them: otherwise it may hold data that must move first.
	// In a global Valkey the other members' primaries count too (checked
	// below, once they are known): a satellite's nodes own no slots, but a
	// fenced old home's still may.
	if len(unreachableRemoved) > 0 && global == nil && !coversAllSlots(allNodes) {
		return notReadyf("nodes %v are unreachable and the others do not own every slot",
			unreachableRemoved)
	}

	// Forget every node ID that no current pod has. Matching on IDs rather
	// than addresses means a pod that restarted with a new IP is never
	// forgotten. FORGET only applies to the node it is sent to, so it goes to
	// every node, or the others gossip the removed one straight back.
	liveIDs := map[string]bool{}
	for _, node := range allNodes {
		liveIDs[node.id] = true
	}
	// In a global Valkey the other members' nodes are not ours to forget,
	// and neither is a node whose hostname names no member.
	var foreign map[string]*peerInfo
	var members map[string]string
	var claims map[string]homeClaim
	if global != nil {
		versionErr := checkGlobalVersions(allNodes)
		cond := metav1.Condition{Type: hyperv1.GlobalConditionUnsupportedVersion, Status: metav1.ConditionFalse,
			Reason: "Supported", Message: fmt.Sprintf("every node runs Valkey %d or later", hyperv1.GlobalMinMajorVersion)}
		if versionErr != nil {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "TooOld", versionErr.Error()
		}
		r.globalCondition(ctx, global, cond)
		if versionErr != nil {
			return versionErr
		}
		foreign, members = global.foreignPeers(valkey, allNodes)
		if len(unreachableRemoved) > 0 && !coversAllSlotsWithForeign(allNodes, foreign) {
			return notReadyf("nodes %v are unreachable and the others do not own every slot",
				unreachableRemoved)
		}
		statuses := global.memberStatuses(allNodes, foreign, members)
		r.patchGlobalStatus(ctx, global, func(st *hyperv1.ValkeyGlobalStatus) { st.Members = statuses })
		for id, m := range members {
			liveIDs[id] = true
			if m == "" {
				logger.Info("leaving a node that names no member alone", "id", id, "host", foreign[id].host)
			}
		}
		// Before anything that moves a primary: a member whose copy of the
		// spec is older than another's is fenced and acts as a satellite.
		claims = r.reconcileHomeEpoch(ctx, valkey, global, allNodes, foreign, members)
	}
	stale := map[string]bool{}
	for _, node := range allNodes {
		for id := range node.knownIDs {
			if !liveIDs[id] {
				stale[id] = true
			}
		}
	}
	// A primary whose pod came back with a new ID still has its data on its
	// replicas: promote one before the old ID is forgotten.
	// Only the home of placement Home promotes: a fenced member's primaries
	// belong to the home that replaced it, and with placement Spread
	// Valkey's election always has a majority. Otherwise a vanished primary
	// that still owns slots is not forgotten either: its shard is left to
	// Valkey's election (or the new home's promotion), and forgetting it
	// would leave the slots unowned with the data on an orphaned replica.
	promote := replicasToPromote(allNodes, stale)
	if len(promote) > 0 && global != nil && !global.promotes() {
		for _, node := range promote {
			if ownsSlotsInView(allNodes, node.primary) {
				delete(stale, node.primary)
				logger.Info("keeping a vanished primary that owns slots for an election", "id", node.primary, "replica", node.name)
			}
		}
		promote = nil
	}
	// TAKEOVER needs no agreement, so it must never reach a shard whose
	// primary may still be alive. By now every desired pod has answered, and
	// the old primary's ID is one no pod has: its process is gone. See
	// docs/design/takeover-and-forget.md before changing any of this.
	if len(promote) > 0 {
		names := make([]string, 0, len(promote))
		for _, node := range promote {
			// A TAKEOVER sent by an earlier reconcile may already have
			// promoted the node before gossip shows it: ask the node itself
			// rather than send it (and report it) again.
			if role, err := nodeRole(ctx, node); err == nil && role == infoRolePrimary {
				names = append(names, node.name)
				continue
			}
			// TAKEOVER needs no agreement from the old primary, whose ID no
			// pod has any more.
			if err := node.client.Do(ctx, node.client.B().ClusterFailover().Takeover().Build()).Error(); err != nil {
				return fmt.Errorf("promoting %s to replace vanished primary %s: %w", node.name, node.primary, err)
			}
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
				fmt.Sprintf("Promoted %s to replace primary %s, whose pod restarted without its data", node.name, node.primary))
			names = append(names, node.name)
		}
		return notReadyf("waiting for %v to take over from vanished primaries", names)
	}
	for id := range stale {
		for _, node := range allNodes {
			if !node.knownIDs[id] {
				continue
			}
			if err := node.client.Do(ctx, node.client.B().ClusterForget().NodeId(id).Build()).Error(); err != nil {
				logger.Info("cluster forget failed", "node", node.name, "forget", id, "error", err.Error())
			}
			delete(node.knownIDs, id)
		}
		logger.Info("forgot removed node", "id", id)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Forget", "%s",
			fmt.Sprintf("Node %s removed from %s/%s", id, valkey.Namespace, valkey.Name))
	}
	// The other members' nodes know the removed IDs too and would gossip
	// them straight back.
	if global != nil && len(stale) > 0 {
		r.forgetOnForeign(ctx, valkey, foreign, members, stale)
	}
	if err := clusterConverged(allNodes, podIPAddrs); err != nil {
		return err
	}

	// With placement Spread the home only creates the slots; once they
	// exist, every member places its own shards. The home keeps creating
	// until every slot is owned (an interrupted creation is finished), unless
	// another member's primary already owns some: the cluster exists. A home
	// that knows of no slot at all first asks the other members, so that one
	// that lost its nodes.conf joins them instead of creating a second
	// cluster.
	if global.spread() && global.home() && len(allNodes) > 0 && !slotsAssigned(allNodes, foreign) {
		if member := r.memberWithSlots(ctx, valkey, global); member != "" {
			return r.meetMember(ctx, valkey, global, allNodes, member)
		}
	}
	if global.spread() && (!global.home() || foreignOwnsSlots(foreign) || coversAllSlotsWithForeign(allNodes, foreign)) {
		r.globalCondition(ctx, global, metav1.Condition{Type: hyperv1.GlobalConditionPromotion,
			Status: metav1.ConditionFalse, Reason: "Spread",
			Message: "primaries are spread over the members: Valkey's own election replaces a lost member's"})
		return r.reconcileSpread(ctx, valkey, global, allNodes, foreign, claims)
	}
	if global != nil && !global.home() {
		cond := metav1.Condition{Type: hyperv1.GlobalConditionPromotion, Status: metav1.ConditionFalse,
			Reason: "NotHome", Message: fmt.Sprintf("member %s is a satellite of home %s", global.member, global.effectiveHome())}
		if global.fenced {
			cond.Reason, cond.Message = "SplitHome", fmt.Sprintf("member %s is fenced: see SplitHome", global.member)
		}
		r.globalCondition(ctx, global, cond)
		return r.reconcileSatellite(ctx, valkey, global, allNodes, foreign)
	}
	if global != nil && !global.spread() {
		if err := r.reconcileHomeForeign(ctx, valkey, global, allNodes, foreign, claims); err != nil {
			return err
		}
	}

	// Pick each shard's primary among the pods that survive the desired size.
	primaries, failover := selectPrimaries(allNodes, int(resources.ShardCount(valkey)), expectedNodeCount)
	for i, primary := range primaries {
		if primary == nil {
			return notReadyf("shard %d has no eligible node", i)
		}
		if failover[primary] {
			// Promote the replica instead of copying the data elsewhere.
			if err := primary.client.Do(ctx, primary.client.B().ClusterFailover().Build()).Error(); err != nil {
				return fmt.Errorf("failing over shard %d to %s: %w", i, primary.name, err)
			}
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Failover", "Failover", "%s",
				fmt.Sprintf("Promoted %s to primary of shard %d", primary.name, i))
			return notReadyf("waiting for failover to %s", primary.name)
		}
		if !primary.isPrimary() {
			// A replica with no better candidate (e.g. a brand new shard):
			// detach it so it can own slots.
			if err := primary.client.Do(ctx, primary.client.B().ClusterReset().Build()).Error(); err != nil {
				return fmt.Errorf("detaching %s to become primary of shard %d: %w", primary.name, i, err)
			}
			return notReadyf("waiting for %s to rejoin as a primary", primary.name)
		}
	}

	if err := migrationsInFlight(ctx, primaries); err != nil {
		return err
	}
	plan, err := planReshard(allNodes, primaries)
	if err != nil {
		return err
	}
	if !plan.empty() {
		if err := r.applyReshard(ctx, valkey, plan, primaries); err != nil {
			return err
		}
	}

	// Configure replicas, keeping existing primary/replica pairs where the
	// shard has room.
	for node, master := range assignReplicas(allNodes, primaries, expectedNodeCount, int(resources.ReplicaCount(valkey))) {
		err = node.client.Do(ctx, node.client.B().ClusterReplicate().NodeId(master.id).Build()).Error()
		if err != nil {
			// A primary that was just drained may still be deleting the
			// migrated keys; Valkey refuses until it is empty. That is only
			// transient when the node owns no slots: one that still does was
			// left behind by a migration and needs attention, not a requeue.
			if strings.Contains(strings.ToLower(err.Error()), "must be empty") {
				owned, ownErr := ownSlots(ctx, node)
				if ownErr == nil && len(owned) == 0 {
					return notReadyf("%s cannot replicate %s yet: %v", node.name, master.name, err)
				}
				if ownErr == nil {
					err = fmt.Errorf("%s still owns %d slot ranges: %w", node.name, len(owned), err)
				}
			}
			logger.Error(err, "failed to cluster replicate")
			return err
		}
		logger.Info("configured replica", "primary", master.name, "node", node.name)
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
			fmt.Sprintf("Configured %s as a replica of %s for %s/%s", node.name, master.name,
				valkey.Namespace,
				valkey.Name))
	}

	// log cluster details after init
	if len(connectedNodes) > 0 {
		vc := connectedNodes[0].client
		_ = logClusterDetails(ctx, vc)
	}

	return nil
}

func (r *ValkeyReconciler) getClusterNodes(ctx context.Context, valkey *hyperv1.Valkey, selector map[string]string) (map[string]*valkeyNode, func(), error) {
	logger := log.FromContext(ctx)

	closeFuncs := make([]func(), 0)
	closer := func() {
		for _, closeFunc := range closeFuncs {
			closeFunc()
		}
	}

	podList := &corev1.PodList{}
	if err := r.List(ctx, podList, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(selector)); err != nil {
		logger.Error(err, "failed to list nodes")
		return nil, func() {}, err
	}

	nodes := make(map[string]*valkeyNode, len(podList.Items))
	for _, pod := range podList.Items {
		num, err := stsPodIndex(pod.Name)
		if err != nil {
			logger.Error(err, "failed to extract number from node name")
			return nil, func() {}, err
		}
		shard := num % int(resources.ShardCount(valkey))

		nodes[pod.Name] = &valkeyNode{
			name:         pod.Name,
			shard:        shard,
			index:        num,
			ip:           pod.Status.PodIP,
			host:         pod.Spec.NodeName,
			knownIDs:     map[string]bool{},
			knownIPs:     map[string]bool{},
			peerAddrs:    map[string]string{},
			handshakeIPs: map[string]bool{},
			peers:        map[string]*peerInfo{},
		}
	}
	zones := r.hostZones(ctx, nodes)
	for _, node := range nodes {
		node.zone = zones[node.host]
	}

	for _, node := range nodes {
		if node.ip == "" {
			// Pod not scheduled or not started yet; it stays unconnected and
			// callers wait for it instead of dialing an empty address.
			continue
		}
		vc, err := r.getClient(ctx, valkey, fmt.Sprintf("%s:%d", node.ip, resources.ValkeyPort))
		if err != nil {
			node.connected = false
		}
		if vc == nil {
			logger.Error(fmt.Errorf("failed to create valkey client"), "failed to create valkey client", "node", node.name)
			continue
			//return nil, closer, fmt.Errorf("failed to create valkey client")
		}
		closeFuncs = append(closeFuncs, vc.Close)
		node.client = vc

		// fetch node details
		// A node that accepts the connection but fails its commands stays
		// unconnected, so initCluster can decide whether it may be left out.
		info, err := vc.Do(ctx, vc.B().Info().Build()).ToString()
		if err != nil {
			logger.Error(err, "failed to fetch node info", "node", node.name)
			continue
		}

		if err := node.readInfo(info); err != nil {
			logger.Error(err, "failed to parse node info", "node", node.name)
		}

		// fetch cluster details
		info, err = vc.Do(ctx, vc.B().ClusterNodes().Build()).ToString()
		if err != nil {
			logger.Error(err, "failed to fetch cluster nodes info", "node", node.name)
			continue
		}

		for _, line := range strings.Split(info, "\n") {
			line = strings.TrimSuffix(strings.TrimPrefix(line, "txt:"), "\r")
			if line == "" {
				continue
			}
			parts := strings.Split(line, " ")
			if len(parts) < 4 {
				logger.Error(fmt.Errorf("invalid cluster node info"), "invalid cluster node info", "line", line)
				continue
			}
			ip := removePort(parts[1])
			if ip != "" {
				node.knownIPs[ip] = true
			}
			flags := strings.Split(parts[2], ",")
			// A handshake entry carries a random placeholder ID that is
			// replaced once the MEET completes; it is not a cluster member.
			if slices.Contains(flags, "handshake") {
				node.handshakeIPs[ip] = true
			} else {
				node.knownIDs[parts[0]] = true
				node.peerAddrs[parts[0]] = ip
				if !slices.Contains(flags, "myself") {
					peer := &peerInfo{id: parts[0], ip: ip, host: hostOf(parts[1]), flags: flags}
					if !slices.Contains(flags, "master") {
						peer.primary = parts[3]
					}
					if len(parts) > 8 {
						peer.slots = parseSlotFields(parts[8:])
					}
					node.peers[parts[0]] = peer
				}
			}
			if slices.Contains(flags, "myself") {
				if !slices.Contains(flags, "master") {
					node.primary = parts[3]
				}
				node.id = parts[0]
				node.port = resources.ValkeyPort
				node.flags = flags
				node.connected = true
				if len(parts) > 8 {
					node.slots = parseSlotFields(parts[8:])
				}
			}
		}
	}

	return nodes, closer, nil
}

// hostZones looks up the zone of each host the nodes run on. Zones only
// refine how replicas are paired with primaries, so a host that can't be read
// (no RBAC on nodes, say) is left out instead of failing the reconcile.
func (r *ValkeyReconciler) hostZones(ctx context.Context, nodes map[string]*valkeyNode) map[string]string {
	c := &r.zones
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]zoneEntry{}
	}
	now := time.Now()
	zones := map[string]string{}
	for _, node := range nodes {
		if node.host == "" {
			continue
		}
		if _, seen := zones[node.host]; seen {
			continue
		}
		if e, ok := c.entries[node.host]; ok && now.Before(e.expires) {
			zones[node.host] = e.zone
			continue
		}
		zone := ""
		k8sNode := &corev1.Node{}
		if err := r.Get(ctx, types.NamespacedName{Name: node.host}, k8sNode); err != nil {
			logger := log.FromContext(ctx)
			if !c.warned {
				// Say it once loudly: without zones, replicas are only
				// spread across hosts, not zones.
				c.warned = true
				logger.Info("cannot read node zones; zone-aware replica placement is off", "node", node.host, "error", err.Error())
			} else {
				logger.V(1).Info("cannot read node zone", "node", node.host, "error", err.Error())
			}
		} else {
			zone = k8sNode.Labels[corev1.LabelTopologyZone]
		}
		zones[node.host] = zone
		c.entries[node.host] = zoneEntry{zone: zone, expires: now.Add(zoneTTL)}
	}
	return zones
}

// getClient returns a valkey client that talks only to the given address. It
// is never a cluster-mode client: those route commands to the endpoints nodes
// advertise, which can be stale (an old pod IP) exactly when the operator has
// to repair them.
func (r *ValkeyReconciler) getClient(ctx context.Context, valkey *hyperv1.Valkey, address string) (valkeyClient.Client, error) {
	logger := log.FromContext(ctx)

	opt, err := r.cachedClientOption(ctx, valkey)
	if err != nil {
		return nil, err
	}
	opt.InitAddress = []string{address}
	opt.ForceSingleClient = true
	vc, err := valkeyClient.NewClient(opt)
	if err != nil {
		logger.Error(err, "failed to create valkey client", "address", address)
		return nil, err
	}
	return vc, nil
}

// valkeyDialTimeout bounds connecting to a node.
const valkeyDialTimeout = 5 * time.Second

// valkeyCommandTimeout bounds how long a connection waits on a write, or on a
// node that answers neither a command nor the keep-alive PING, before the
// command fails. It is valkey-go's default today, pinned so an upgrade can't
// change it, and matches migrateTimeoutMs, the longest a MIGRATE batch may
// stall the source node.
const valkeyCommandTimeout = 10 * time.Second

// clientOption returns the credentials and TLS settings for connecting to
// valkey; the caller fills in the addresses.
func (r *ValkeyReconciler) clientOption(ctx context.Context, valkey *hyperv1.Valkey) (valkeyClient.ClientOption, error) {
	logger := log.FromContext(ctx)

	opt := valkeyClient.ClientOption{
		// Spelled out rather than left to the library's defaults: a node
		// that stops answering must fail the command, not hang the reconcile
		// (whose context has no deadline) and every Valkey queued behind it.
		Dialer:           net.Dialer{Timeout: valkeyDialTimeout},
		ConnWriteTimeout: valkeyCommandTimeout,
	}
	if !valkey.Spec.AnonymousAuth {
		var err error
		opt.Password, err = r.clusterPassword(ctx, valkey)
		if err != nil {
			logger.Error(err, "failed to get password")
			return opt, err
		}
	}

	if valkey.Spec.TLS {
		ca, err := r.getCACertificate(ctx, valkey)
		if err != nil {
			logger.Error(err, "failed to get ca certificate")
			return opt, err
		}
		if ca == "" {
			return opt, fmt.Errorf("ca certificate not ready")
		}
		certpool, err := x509.SystemCertPool()
		if err != nil {
			logger.Error(err, "failed to get system cert pool")
			return opt, err
		}
		certpool.AppendCertsFromPEM([]byte(ca))
		opt.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    certpool,
			ServerName: valkey.Name,
		}
	}
	return opt, nil
}

// setClusterAnnounceIp makes every node announce its LoadBalancer IP. A node
// that already does is left alone, so a settled cluster costs one CONFIG GET
// per node and raises no events. Services still waiting for an address are a
// transient state (errClusterNotReady); anything else is a real error.
func (r *ValkeyReconciler) setClusterAnnounceIp(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	ips, pending, err := r.fetchExternalIPs(ctx, valkey)
	if err != nil {
		return err
	}
	if pending != "" {
		return notReadyf("Service %s has no LoadBalancer address yet", pending)
	}
	pods := make([]string, 0, len(ips))
	for pod := range ips {
		pods = append(pods, pod)
	}
	sort.Strings(pods)
	for _, podName := range pods {
		if err := r.announceIP(ctx, valkey, podName, ips[podName]); err != nil {
			logger.Error(err, "failed to set cluster announce ip", "pod", podName)
			return err
		}
	}
	return nil
}

// announceIP sets cluster-announce-ip on one pod, unless it already holds ip.
//
// A pod that can't be reached is a transient state (errClusterNotReady): a
// held rollout has often just restarted it, and its DNS name comes back once
// it is ready. Only an error the server itself answers with is a real one.
func (r *ValkeyReconciler) announceIP(ctx context.Context, valkey *hyperv1.Valkey, podName, ip string) error {
	address := net.JoinHostPort(fmt.Sprintf("%s.%s-headless.%s.svc", podName, valkey.Name, valkey.Namespace),
		strconv.Itoa(resources.ValkeyPort))
	vc, err := r.getClient(ctx, valkey, address)
	if err != nil {
		return unreachable(podName, err)
	}
	defer vc.Close()

	current, err := vc.Do(ctx, vc.B().ConfigGet().Parameter("cluster-announce-ip").Build()).AsStrMap()
	if err != nil {
		return unreachable(podName, fmt.Errorf("reading cluster-announce-ip on %s: %w", podName, err))
	}
	if current["cluster-announce-ip"] == ip {
		return nil
	}
	if err := vc.Do(ctx, vc.B().ConfigSet().ParameterValue().ParameterValue("cluster-announce-ip", ip).Build()).Error(); err != nil {
		return unreachable(podName, fmt.Errorf("setting cluster-announce-ip on %s: %w", podName, err))
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Setting", "Configure", "%s",
		fmt.Sprintf("Set cluster announce ip %s on pod %s for %s/%s", ip, podName, valkey.Namespace, valkey.Name))
	return nil
}

// unreachable marks err as transient (errClusterNotReady) when it is a
// network failure a restarting pod causes: no DNS entry yet, a refused or
// timed out connection, a connection closed under the client. Anything else
// (an error the server answered, a missing password Secret or CA, a
// certificate that doesn't verify, a cancelled reconcile) a retry won't fix,
// so it is returned as it is and reaches the Degraded condition.
func unreachable(podName string, err error) error {
	if transientNetErr(err) {
		return notReadyf("pod %s is not reachable yet: %v", podName, err)
	}
	return err
}

// transientNetErr reports whether err is a network failure that goes away
// once the pod it was dialling is back.
func transientNetErr(err error) bool {
	var certErr *tls.CertificateVerificationError
	var authorityErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &authorityErr) ||
		errors.As(err, &hostErr) || errors.As(err, &invalidErr) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	// A TLS alert the server sent (a certificate it rejects, no protocol in
	// common) and a reply that isn't TLS at all come back the same way on
	// every dial.
	var opErr *net.OpError
	var recordErr tls.RecordHeaderError
	if (errors.As(err, &opErr) && opErr.Op == "remote error") || errors.As(err, &recordErr) {
		return false
	}
	// A deadline counts as transient: a pod that stops answering (one being
	// stopped, say) times out the command, and the next dial can succeed.
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, valkeyClient.ErrClosing) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNREFUSED)
}

// fetchExternalIPs maps each pod to the LoadBalancer IP its Service was
// given, or names a Service with no address yet (pending).
func (r *ValkeyReconciler) fetchExternalIPs(ctx context.Context, valkey *hyperv1.Valkey) (map[string]string, string, error) {
	sel := resources.SelectorLabels(valkey)
	sel["app.kubernetes.io/component"] = "valkey-external"
	svcs := &corev1.ServiceList{}
	if err := r.List(ctx, svcs, client.InNamespace(valkey.Namespace), client.MatchingLabels(sel)); err != nil {
		return nil, "", fmt.Errorf("listing the LoadBalancer Services: %w", err)
	}
	ips, pending := externalIPs(valkey, svcs.Items)
	return ips, pending, nil
}

// externalIPs maps each pod to the IP of its <valkey>-external-<i> Service.
//
// A load balancer that reports only a hostname (AWS's ELB and NLB do) has no
// IP to announce: its pod keeps announcing its own address, and there is
// nothing to wait for. Only a Service with no ingress at all is pending.
func externalIPs(valkey *hyperv1.Valkey, svcs []corev1.Service) (map[string]string, string) {
	prefix := valkey.Name + "-external-"
	ips := map[string]string{}
	for _, svc := range svcs {
		// The pod index is the Service's suffix, not whatever is left once
		// "-external" is cut out: the Valkey's own name may contain it.
		index, ok := strings.CutPrefix(svc.Name, prefix)
		if !ok || index == "" {
			continue
		}
		if _, err := strconv.Atoi(index); err != nil {
			continue
		}
		ingress := svc.Status.LoadBalancer.Ingress
		if len(ingress) == 0 || (ingress[0].IP == "" && ingress[0].Hostname == "") {
			return nil, svc.Name
		}
		if ingress[0].IP == "" {
			continue
		}
		ips[valkey.Name+"-"+index] = ingress[0].IP
	}
	return ips, ""
}

func (r *ValkeyReconciler) upsertExternalAccessLBSvc(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting external access (NodePort/LoadBalancer)")

	for i := 0; i < int(resources.ShardCount(valkey)); i++ {
		svc := resources.ExternalService(valkey, i)
		if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
			return err
		}
		created, err := r.applyOwned(ctx, svc)
		if err != nil {
			logger.Error(err, "failed to apply external access svc")
			return err
		}
		if created {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
				fmt.Sprintf("Service %s/%s is created", valkey.Namespace, valkey.Name+"-external"))
		}
	}
	return nil
}

func (r *ValkeyReconciler) upsertExternalAccessProxySvc(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting external proxy load balancer service")

	svc := resources.ProxyService(valkey)
	if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, svc)
	if err != nil {
		logger.Error(err, "failed to apply external proxy svc")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Service %s/%s is created", valkey.Namespace, valkey.Name+"-proxy"))
	}
	return nil
}

func (r *ValkeyReconciler) upsertProxyCertificate(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting proxy certificate")

	if ea := valkey.Spec.ExternalAccess; ea != nil && ea.IssuerRef != nil {
		r.warnIssuerKind(ctx, valkey, "spec.externalAccess.issuerRef", resources.ToIssuerReference(ea.IssuerRef))
	}
	cert := resources.ProxyCertificate(valkey)
	op, err := r.applyCertificate(ctx, valkey, cert)
	if err != nil {
		logger.Error(err, "failed to upsert proxy certificate")
		return err
	}
	if op == controllerutil.OperationResultCreated {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Certificate %s/%s is created", valkey.Namespace, cert.Name))
	}
	return nil
}

// warnIssuerKind flags an issuerRef without a kind that names a ClusterIssuer
// but no Issuer. cert-manager reads an empty kind as Issuer, unlike the
// deprecated certIssuerType, which defaults to ClusterIssuer, so swapping
// certIssuer for issuerRef without a kind leaves the certificate unissued.
func (r *ValkeyReconciler) warnIssuerKind(ctx context.Context, valkey *hyperv1.Valkey, field string, ref cmetav1.IssuerReference) {
	if ref.Kind != "" || (ref.Group != "" && ref.Group != certv1.SchemeGroupVersion.Group) {
		return
	}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: ref.Name}, &certv1.Issuer{})
	if !apierrors.IsNotFound(err) {
		return
	}
	if err := r.Get(ctx, types.NamespacedName{Name: ref.Name}, &certv1.ClusterIssuer{}); err != nil {
		return
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "IssuerKind", "Reconcile", "%s",
		fmt.Sprintf("%s.name %q has no kind, so cert-manager looks for an Issuer in %s, but only a ClusterIssuer of that name exists; set %s.kind: ClusterIssuer",
			field, ref.Name, valkey.Namespace, field))
}

// applyCertificate creates the certificate or updates the fields the operator
// owns on the live object. Updating the live object keeps its resourceVersion,
// which cert-manager >= 1.20 requires on every update.
//
// The operator owns the certificate's labels outright, so a label removed from
// the Valkey is removed here too instead of lingering.
func (r *ValkeyReconciler) applyCertificate(ctx context.Context, valkey *hyperv1.Valkey, desired *certv1.Certificate) (controllerutil.OperationResult, error) {
	cert := &certv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
	return controllerutil.CreateOrUpdate(ctx, r.Client, cert, func() error {
		cert.Labels = maps.Clone(desired.Labels)
		cert.Spec.CommonName = desired.Spec.CommonName
		cert.Spec.SecretName = desired.Spec.SecretName
		cert.Spec.IssuerRef = desired.Spec.IssuerRef
		cert.Spec.DNSNames = desired.Spec.DNSNames
		cert.Spec.IPAddresses = desired.Spec.IPAddresses
		return controllerutil.SetControllerReference(valkey, cert, r.Scheme)
	})
}

func (r *ValkeyReconciler) upsertExternalAccessProxySecret(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting external proxy configmap")

	var password, upstream string
	if !valkey.Spec.AnonymousAuth {
		// Clients use the Valkey's password; the proxy reaches the pods
		// with the one they run with, which differs during a rotation.
		var err error
		if password, err = r.GetPassword(ctx, valkey); err != nil {
			logger.Error(err, "failed to get password")
			return err
		}
		if upstream, err = r.clusterPassword(ctx, valkey); err != nil {
			logger.Error(err, "failed to get password")
			return err
		}
	}
	secret := resources.ProxySecret(valkey, password, upstream)
	if err := controllerutil.SetControllerReference(valkey, secret, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, secret)
	if err != nil {
		logger.Error(err, "failed to apply external proxy secret")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Secret %s/%s is created", valkey.Namespace, valkey.Name+"-proxy"))
	}
	return nil
}

func (r *ValkeyReconciler) upsertExternalAccessProxyDeployment(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting external proxy deployment")

	proxyDeployment := resources.ProxyDeployment(valkey)

	if err := controllerutil.SetControllerReference(valkey, proxyDeployment, r.Scheme); err != nil {
		return err
	}
	existing := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(proxyDeployment), existing); err == nil {
		// The selector is immutable; keep the live one and make sure the
		// pod template still matches it.
		proxyDeployment.Spec.Selector = existing.Spec.Selector
		proxyDeployment.Spec.Template.Labels = resources.MergeLabels(proxyDeployment.Spec.Template.Labels, existing.Spec.Selector.MatchLabels)
	} else if !apierrors.IsNotFound(err) {
		logger.Error(err, "failed to fetch external proxy deployment")
		return err
	}
	created, err := r.applyOwned(ctx, proxyDeployment)
	if err != nil {
		logger.Error(err, "failed to apply external proxy deployment")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Deployment %s/%s is created", valkey.Namespace, valkey.Name+"-proxy"))
	}
	return nil
}

func (r *ValkeyReconciler) upsertServiceHeadless(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting service")

	svc := resources.HeadlessService(valkey)
	if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, svc)
	if err != nil {
		logger.Error(err, "failed to apply headless service")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Service %s/%s is created", valkey.Namespace, valkey.Name+"-headless"))
	}
	return nil
}

func (r *ValkeyReconciler) upsertMetricsService(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting metrics service")

	svc := resources.MetricsService(valkey)
	if err := controllerutil.SetControllerReference(valkey, svc, r.Scheme); err != nil {
		return err
	}
	created, err := r.applyOwned(ctx, svc)
	if err != nil {
		logger.Error(err, "failed to apply metrics service")
		return err
	}
	if created {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Service %s/%s is created", valkey.Namespace, valkey.Name+"-metrics"))
	}
	return nil
}

func (r *ValkeyReconciler) upsertServiceMonitor(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting prometheus service monitor")

	sm := resources.ServiceMonitor(valkey)
	if err := controllerutil.SetControllerReference(valkey, sm, r.Scheme); err != nil {
		return err
	}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, sm)
	if err != nil && apierrors.IsNotFound(err) {
		if err := r.Create(ctx, sm); err != nil {
			logger.Error(err, "failed to create prometheus service monitor")
			return err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("ServiceMonitor %s/%s is created", valkey.Namespace, valkey.Name))
	} else if err != nil {
		logger.Error(err, "failed to fetch prometheus service monitor")
		return err
	} else if err == nil && false { // detect changes
		// updates here
		if err := r.Update(ctx, sm); err != nil {
			logger.Error(err, "failed to update prometheus service monitor")
			return err
		}
	}
	return nil
}

func (r *ValkeyReconciler) upsertCertificate(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting certificate")

	r.warnIssuerKind(ctx, valkey, "spec.issuerRef", resources.ServerIssuerRef(valkey))
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	var domains []string
	if global != nil {
		// Every member's nodes, by the clusterset names they announce.
		for _, m := range global.spec.Members {
			domains = append(domains, "*."+resources.HeadlessDomain(valkey, m.Name, global.spec.ClusterSetDomain))
		}
	}
	cert := resources.Certificate(valkey, domains...)

	op, err := r.applyCertificate(ctx, valkey, cert)
	if err != nil {
		logger.Error(err, "failed to upsert certificate")
		return err
	}
	switch op {
	case controllerutil.OperationResultCreated:
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Certificate %s/%s is created", valkey.Namespace, valkey.Name))
	case controllerutil.OperationResultUpdated:
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s",
			fmt.Sprintf("Certificate %s/%s is updated", valkey.Namespace, valkey.Name))
	}

	return nil
}

func (r *ValkeyReconciler) getServicePassword(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	logger := log.FromContext(ctx)

	secret := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: resources.PasswordSecretName(valkey)}, secret)
	if err != nil {
		logger.Error(err, "failed to fetch secret", "name", resources.PasswordSecretName(valkey))
		return "", err
	}
	if secret.Data == nil {
		return "", fmt.Errorf("secret %s/%s is empty", valkey.Namespace, resources.PasswordSecretName(valkey))
	}
	if secret.Data[resources.PasswordSecretKey(valkey)] == nil {
		return "", fmt.Errorf("key %s is empty in secret %s/%s", resources.PasswordSecretKey(valkey), valkey.Namespace, resources.PasswordSecretName(valkey))
	}
	return string(secret.Data[resources.PasswordSecretKey(valkey)]), nil
}

func (r *ValkeyReconciler) upsertSecret(ctx context.Context, valkey *hyperv1.Valkey, once bool) (string, error) {
	logger := log.FromContext(ctx)

	if valkey.Spec.ServicePassword != nil {
		return r.getServicePassword(ctx, valkey)
	}

	logger.Info("upserting secret")
	rs, err := randString(16)
	if err != nil {
		return "", err
	}

	secret := resources.PasswordSecret(valkey, rs)
	if err := controllerutil.SetControllerReference(valkey, secret, r.Scheme); err != nil {
		return "", err
	}
	err = r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, secret)
	if err != nil && apierrors.IsNotFound(err) {
		if err := r.Create(ctx, secret); err != nil {
			logger.Error(err, "failed to update secret")
			return "", err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("Secret %s/%s is created", valkey.Namespace, valkey.Name))
	} else if err == nil && !once {
		if err := r.Update(ctx, secret); err != nil {
			logger.Error(err, "failed to create secret")
			return "", err
		}
	} else if err != nil {
		logger.Error(err, "failed fetching secret")
		return "", err
	}
	return string(secret.Data["password"]), nil
}

func (r *ValkeyReconciler) upsertServiceAccount(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting service account")
	sa := resources.ServiceAccount(valkey)
	if err := controllerutil.SetControllerReference(valkey, sa, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, sa); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Get existing resource
			existingSA := &corev1.ServiceAccount{}
			if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, existingSA); err != nil {
				logger.Error(err, "failed to get existing service account")
				return err
			}

			// Check if changes are needed
			desiredLabels := resources.Labels(valkey)
			labelsChanged := !labelsContains(existingSA.Labels, desiredLabels)
			hasControllerRef := hasValkeyControllerReferences(existingSA.OwnerReferences, sa.OwnerReferences)

			// Skip patch if no changes needed
			if !labelsChanged && hasControllerRef {
				logger.Info("service account already up to date, skipping patch")
				return nil
			}

			// Create patch only if changes are needed
			patch := client.MergeFrom(existingSA.DeepCopy())

			// Update labels if changed
			if labelsChanged {
				existingSA.Labels = resources.MergeLabels(existingSA.Labels, desiredLabels)
			}

			// Add controller reference if missing
			if !hasControllerRef {
				if err := controllerutil.SetControllerReference(valkey, existingSA, r.Scheme); err != nil {
					logger.Error(err, "failed to set controller reference")
					return err
				}
			}

			// Apply patch
			if err := r.Patch(ctx, existingSA, patch); err != nil {
				logger.Error(err, "failed to patch service account")
				return err
			}
		} else {
			logger.Error(err, "failed to create service account")
			return err
		}
	} else {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("ServiceAccount %s/%s is created", valkey.Namespace, valkey.Name))
	}
	return nil
}

// removePort returns the IP of a CLUSTER NODES address, ip:port@cport with an
// optional ,hostname. IPv6 addresses are not bracketed, so the port is
// whatever follows the last colon.
func removePort(addr string) string {
	addr, _, _ = strings.Cut(addr, ",")
	addr, _, _ = strings.Cut(addr, "@")
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		addr = addr[:i]
	}
	return strings.Trim(addr, "[]")
}

func labelsContains(existing, desired map[string]string) bool {
	for k, v := range desired {
		if existing[k] != v {
			return false
		}
	}
	return true
}

func hasValkeyControllerReferences(ownerRefs []metav1.OwnerReference, valkeyRefs []metav1.OwnerReference) bool {
	for _, valkeyRef := range valkeyRefs {
		if !hasValkeyControllerReference(ownerRefs, valkeyRef) {
			return false
		}
	}
	return true
}

// Compare the owner references of the Valkey resource with the provided reference
// to determine if the Valkey controller is already set as an owner.
// This method does not check for the controller field, as it is not set by default and may modified by other controllers.
func hasValkeyControllerReference(ownerRefs []metav1.OwnerReference, valkeyRef metav1.OwnerReference) bool {
	for _, ref := range ownerRefs {
		if ref.APIVersion == valkeyRef.APIVersion &&
			ref.Kind == valkeyRef.Kind &&
			ref.Name == valkeyRef.Name {
			return true
		}
	}

	return false
}

func (r *ValkeyReconciler) balanceNodes(ctx context.Context, valkey *hyperv1.Valkey) error { // nolint: gocyclo
	logger := log.FromContext(ctx)

	// connect to the first node!
	initHost := fmt.Sprintf("%s-0.%s-headless.%s.svc", valkey.Name, valkey.Name, valkey.Namespace)
	initAddress := fmt.Sprintf("%s:%d", initHost, resources.ValkeyPort)
	// getClient is a single-node client: with a cluster-mode client this PING
	// went to the node's advertised endpoint, a stale IP after a restart, and
	// the CLUSTER MEET below that repairs it never ran.
	vClient, err := r.getClient(ctx, valkey, initAddress)
	if err != nil {
		logger.Error(err, "failed to create valkey client")
		return err
	}
	defer vClient.Close()
	if err := vClient.Do(ctx, vClient.B().Ping().Build()).Error(); err != nil {
		logger.Error(err, "failed to ping valkey")
		return err
	}

	logger.Info("balancing nodes")
	nodes, err := vClient.Do(ctx, vClient.B().ClusterNodes().Build()).ToString()
	if err != nil {
		logger.Error(err, "failed to get nodes")
		return err
	}
	ids := map[string]string{}
	for _, node := range strings.Split(nodes, "\n") {
		if node == "" {
			continue
		}
		line := strings.Split(node, " ")
		id := strings.ReplaceAll(line[0], "txt:", "")
		addr := removePort(line[1])
		/*
			addrs, err := net.LookupAddr(addr)
			if err != nil {
				logger.Error(err, "failed to lookup addr", "valkey", valkey.Name, "namespace", valkey.Namespace, "addr", addr)
				continue
			}
			ip := strings.Split(addrs[0], ".")[0]
		*/
		//namespace := strings.Split(addrs[0], ".")[1]
		ids[addr] = id
	}
	expectedPodsLen := int(resources.PodCount(valkey))
	pods, err := r.getPodIPs(ctx, valkey)
	if err != nil {
		logger.Error(err, "failed to get pod ips")
		return err
	}
	if len(pods) != expectedPodsLen {
		return notReadyf("%d of %d pods have an IP", len(pods), expectedPodsLen)
	}

	// Removed nodes are forgotten by initCluster, which matches node IDs
	// rather than addresses: a pod that restarted with a new IP still shows
	// its old address here until gossip catches up, and must not be forgotten.
	for ipPod, pod := range pods {
		found := false
		for ipId := range ids {
			if ipPod == ipId {
				found = true
				break
			}
		}
		if !found {
			// The new pod must accept connections before CLUSTER MEET; if it
			// doesn't yet, requeue instead of skipping it (which used to leave
			// it out of the cluster with nothing to retry).
			network, err := net.DialTimeout("tcp", net.JoinHostPort(ipPod, strconv.Itoa(resources.ValkeyPort)), 5*time.Second)
			if err != nil {
				return notReadyf("pod %s not accepting connections yet: %v", pod, err)
			}
			if err := network.Close(); err != nil {
				logger.Error(err, "failed to close network")
			}
			res, err := vClient.Do(ctx, vClient.B().ClusterMeet().Ip(ipPod).Port(resources.ValkeyPort).Build()).ToString()
			logger.Info("meeting node "+res, "node", pod)
			if err != nil {
				logger.Error(err, "failed to meet node", "node", pod)
				return err
			}
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s", fmt.Sprintf("Node %s added to %s/%s", pod, valkey.Namespace, valkey.Name))
		}
	}

	return nil
}

func (r *ValkeyReconciler) getPodIPs(ctx context.Context, valkey *hyperv1.Valkey) (map[string]string, error) {
	logger := log.FromContext(ctx)

	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(valkey.Namespace), client.MatchingLabels(resources.SelectorLabels(valkey))); err != nil {
		logger.Error(err, "failed to list pods")
		return nil, err
	}
	ret := map[string]string{}
	for _, pod := range pods.Items {
		if pod.Status.PodIP == "" || pod.DeletionTimestamp != nil {
			continue
		}
		ret[pod.Status.PodIP] = pod.Name + "." + valkey.Name + "-headless." + valkey.Namespace + ".svc"
	}
	return ret, nil
}

// preserveNodesEnv copies VALKEY_NODES from existing into desired when both
// describe a multi-node cluster.
func preserveNodesEnv(existing, desired []corev1.EnvVar) {
	count := func(env []corev1.EnvVar) (int, int) {
		for i, e := range env {
			if e.Name == "VALKEY_NODES" {
				return i, len(strings.Fields(e.Value))
			}
		}
		return -1, 0
	}
	ei, en := count(existing)
	di, dn := count(desired)
	if ei >= 0 && di >= 0 && en > 1 && dn > 1 {
		desired[di].Value = existing[ei].Value
	}
}

func (r *ValkeyReconciler) upsertPodDisruptionBudget(ctx context.Context, valkey *hyperv1.Valkey) error {
	logger := log.FromContext(ctx)

	logger.Info("upserting pod disruption budget")
	pdb := resources.PodDisruptionBudget(valkey)
	// A copy: the Get below reads the stored budget into pdb.
	desired := pdb.Spec.DeepCopy()
	if err := controllerutil.SetControllerReference(valkey, pdb, r.Scheme); err != nil {
		return err
	}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, pdb)
	if err != nil && apierrors.IsNotFound(err) {
		if err := r.Create(ctx, pdb); err != nil {
			logger.Error(err, "failed to create pod disruption budget")
			return err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("PodDisruptionBudget %s/%s is created", valkey.Namespace, valkey.Name))
	} else if err != nil {
		logger.Error(err, "failed to fetch pod disruption budget")
		return err
	} else {
		// The Get replaced the object built above with the stored one, owner
		// reference and labels included, so put back what the operator owns
		// before deciding whether anything needs writing. A budget adopted by a
		// takeover would otherwise carry the operator's spec and no owner:
		// deleting the Valkey leaves it behind, and Owns() never sees its later
		// edits.
		changed := false
		switch owner := metav1.GetControllerOf(pdb); {
		case owner != nil && !metav1.IsControlledBy(pdb, valkey):
			// Another object controls this budget. Returning the
			// AlreadyOwnedError would stop every reconcile here, before the
			// StatefulSet, the bootstrap and the balance, so the budget is left
			// alone and the reason is visible instead.
			logger.Info("pod disruption budget is controlled by another object, leaving it alone",
				"owner", owner.Name, "kind", owner.Kind)
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Skipped", "Skip", "%s",
				fmt.Sprintf("PodDisruptionBudget %s/%s is controlled by %s, leaving it alone",
					valkey.Namespace, valkey.Name, owner.Name))
			return nil
		case owner == nil:
			// No controller: the budget was here before the operator, and taking
			// it over is a change someone should be able to see.
			if err := controllerutil.SetControllerReference(valkey, pdb, r.Scheme); err != nil {
				logger.Error(err, "failed to set the pod disruption budget's owner reference")
				return err
			}
			changed = true
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Adopted", "Adopt", "%s",
				fmt.Sprintf("PodDisruptionBudget %s/%s is adopted", valkey.Namespace, valkey.Name))
		}
		if merged := resources.MergeLabels(pdb.Labels, resources.Labels(valkey)); !maps.Equal(merged, pdb.Labels) {
			pdb.Labels = merged
			changed = true
		}
		// Only the fields the operator owns. Comparing the whole spec reverts
		// what a person sets on the budget, such as an unhealthy pod eviction
		// policy; reading maxUnavailable alone dereferences a nil field on a
		// budget that carries minAvailable, which is the crash this fixes.
		if !equality.Semantic.DeepEqual(pdb.Spec.MaxUnavailable, desired.MaxUnavailable) ||
			!equality.Semantic.DeepEqual(pdb.Spec.Selector, desired.Selector) ||
			pdb.Spec.MinAvailable != nil {
			pdb.Spec.MaxUnavailable = desired.MaxUnavailable
			pdb.Spec.Selector = desired.Selector
			pdb.Spec.MinAvailable = nil
			changed = true
		}
		if !changed {
			return nil
		}
		if err := r.Update(ctx, pdb); err != nil {
			logger.Error(err, "failed to update pod disruption budget")
			return err
		}
	}
	return nil
}

func (r *ValkeyReconciler) upsertStatefulSet(ctx context.Context, valkey *hyperv1.Valkey) error {
	return r.reconcileStatefulSet(ctx, valkey, false)
}

// reconcileStatefulSet creates or updates the StatefulSet. With holdReplicas,
// every change except a shrink of the replica count is applied: used while the
// slots of the pods to be removed have not been drained yet.
func (r *ValkeyReconciler) reconcileStatefulSet(ctx context.Context, valkey *hyperv1.Valkey, holdReplicas bool) error { // nolint:gocyclo
	logger := log.FromContext(ctx)

	logger.Info("upserting statefulset")
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	opts := resources.StatefulSetOptions{Config: r.GlobalConfig, Global: global.view(valkey)}
	if !valkey.Spec.AnonymousAuth {
		st, err := r.readAuthConf(ctx, valkey)
		if err != nil {
			return err
		}
		opts.PasswordRevision = st.revision
	}
	sts := resources.StatefulSet(valkey, opts)
	if err := controllerutil.SetControllerReference(valkey, sts, r.Scheme); err != nil {
		return err
	}

	existingSts := &appsv1.StatefulSet{}
	err = r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, existingSts)
	if err != nil && apierrors.IsNotFound(err) {
		if err := r.Create(ctx, sts); err != nil {
			logger.Error(err, "failed to update statefulset")
			return err
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
			fmt.Sprintf("StatefulSet %s/%s is created", valkey.Namespace, valkey.Name))
		return nil
	} else if err != nil {
		logger.Error(err, "failed fetching statefulset")
		return err
	}

	// VALKEY_NODES only tells the probes whether this is a single node. Keep
	// the existing value while the cluster stays multi-node: rewriting it on
	// every scale changed the pod template and restarted every pod.
	preserveNodesEnv(existingSts.Spec.Template.Spec.Containers[0].Env, sts.Spec.Template.Spec.Containers[0].Env)

	// The selector and volume claim templates are immutable. Older operator
	// versions put the CR's labels in both, so carry over whatever the live
	// object has and keep the pod template matching its selector; otherwise a
	// label change on the CR made every StatefulSet update invalid.
	sts.Spec.Selector = existingSts.Spec.Selector
	sts.Spec.VolumeClaimTemplates = existingSts.Spec.VolumeClaimTemplates
	if existingSts.Spec.Selector != nil {
		sts.Spec.Template.Labels = resources.MergeLabels(sts.Spec.Template.Labels, existingSts.Spec.Selector.MatchLabels)
	}

	// A live template from an operator before auth.conf is compared
	// against the desired one in that older form (see legacyAuthTemplate).
	want := &sts.Spec.Template
	if usesAuthConf(want) && !usesAuthConf(&existingSts.Spec.Template) {
		want = legacyAuthTemplate(valkey, want)
	}
	updateReasons := make([]string, 0)
	if !cmp.Equal(existingSts.Spec.Template.Spec.Containers[0].Env, want.Spec.Containers[0].Env) {
		updateReasons = append(updateReasons, "env")
	}
	if !slices.Equal(existingSts.Spec.Template.Spec.Containers[0].Command, want.Spec.Containers[0].Command) {
		updateReasons = append(updateReasons, "command")
	}
	if !equality.Semantic.DeepEqual(existingSts.Spec.Template.Spec.Containers[0].Resources, sts.Spec.Template.Spec.Containers[0].Resources) {
		updateReasons = append(updateReasons, "resources")
	}
	if !equality.Semantic.DeepEqual(existingSts.Spec.Template.Spec.ImagePullSecrets, sts.Spec.Template.Spec.ImagePullSecrets) {
		updateReasons = append(updateReasons, "imagePullSecrets")
	}
	if schedulingChanged(&existingSts.Spec.Template.Spec, &sts.Spec.Template.Spec) {
		updateReasons = append(updateReasons, "scheduling")
	}
	if !equality.Semantic.DeepEqual(existingSts.Spec.Template.Spec.Containers[0].Lifecycle, sts.Spec.Template.Spec.Containers[0].Lifecycle) {
		updateReasons = append(updateReasons, "lifecycle")
	}
	if !equality.Semantic.DeepEqual(existingSts.Spec.Template.Spec.TerminationGracePeriodSeconds, sts.Spec.Template.Spec.TerminationGracePeriodSeconds) {
		updateReasons = append(updateReasons, "terminationGracePeriod")
	}
	if existingSts.Spec.Template.Annotations[resources.UserConfigHashAnnotation] != sts.Spec.Template.Annotations[resources.UserConfigHashAnnotation] {
		updateReasons = append(updateReasons, "config")
	}
	if existingSts.Spec.Template.Annotations[resources.PasswordRevisionAnnotation] != sts.Spec.Template.Annotations[resources.PasswordRevisionAnnotation] {
		updateReasons = append(updateReasons, "password")
	}

	desiredReplicas := resources.PodCount(valkey)
	switch {
	case holdReplicas && *existingSts.Spec.Replicas > desiredReplicas:
		// Keep the pods until their slots have moved; apply everything else.
		held := *existingSts.Spec.Replicas
		sts.Spec.Replicas = &held
	case *existingSts.Spec.Replicas != desiredReplicas:
		sts.Spec.Replicas = &desiredReplicas
		updateReasons = append(updateReasons, "replicas")
	}
	// sts already carries the exporter when it is wanted (it was added
	// above); note when it is added, removed or changed.
	if reason := exporterChange(existingSts.Spec.Template.Spec.Containers, want.Spec.Containers); reason != "" {
		updateReasons = append(updateReasons, reason)
	}
	if !equality.Semantic.DeepEqual(dataEmptyDir(existingSts), dataEmptyDir(sts)) {
		updateReasons = append(updateReasons, "emptyDir")
	}
	desiredPolicy := resources.NormalizeRetentionPolicy(sts.Spec.PersistentVolumeClaimRetentionPolicy)
	policyDiffers := !equality.Semantic.DeepEqual(
		resources.NormalizeRetentionPolicy(existingSts.Spec.PersistentVolumeClaimRetentionPolicy), desiredPolicy)
	// A server that drops the field (StatefulSetAutoDeletePVC off) stores
	// Retain whatever is sent; once that is recorded for this generation,
	// don't update the StatefulSet again for it on every reconcile.
	if policyDiffers && !retentionPolicyDropped(valkey) {
		updateReasons = append(updateReasons, "pvcRetentionPolicy")
	}
	if !policyDiffers {
		r.setRetentionPolicyCondition(valkey, true)
	}
	if existingSts.Spec.Template.Spec.Containers[0].Image != sts.Spec.Template.Spec.Containers[0].Image {
		updateReasons = append(updateReasons, "image")
	}
	if err := r.checkStorageSpec(ctx, valkey, existingSts); err != nil {
		return err
	}
	if !templateChanged(updateReasons) {
		// Nothing the operator compares in the pod template changed, so
		// send the live one back. Otherwise a replica or retention policy
		// update also carried any difference the comparisons above don't
		// look at (an operator upgrade's, say) into the pods, all at once:
		// holdRollout only paces template changes it is told about.
		sts.Spec.Template = *existingSts.Spec.Template.DeepCopy()
	}
	holdRollout(valkey, existingSts, sts, updateReasons)
	if len(updateReasons) > 0 {
		if err := r.Update(ctx, sts); err != nil {
			logger.Error(err, "failed to update statefulset")
			return err
		}
		// Update fills sts with what the server stored.
		if policyDiffers {
			stored := resources.NormalizeRetentionPolicy(sts.Spec.PersistentVolumeClaimRetentionPolicy)
			r.setRetentionPolicyCondition(valkey, equality.Semantic.DeepEqual(stored, desiredPolicy))
		}
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s",
			fmt.Sprintf("StatefulSet %s/%s is updated (%s)",
				valkey.Namespace, valkey.Name,
				strings.Join(updateReasons, ", "),
			),
		)

	}

	return nil
}

// schedulingChanged reports whether the affinity, topology spread
// constraints, node selector or tolerations differ. Nil and empty compare
// equal, so a StatefulSet written before these fields existed matches the
// defaults and doesn't roll.
func schedulingChanged(existing, desired *corev1.PodSpec) bool {
	return !equality.Semantic.DeepEqual(existing.Affinity, desired.Affinity) ||
		!equality.Semantic.DeepEqual(existing.TopologySpreadConstraints, desired.TopologySpreadConstraints) ||
		!equality.Semantic.DeepEqual(existing.NodeSelector, desired.NodeSelector) ||
		!equality.Semantic.DeepEqual(existing.Tolerations, desired.Tolerations)
}

// checkStorageSpec compares the storage the spec asks for with the
// StatefulSet's (immutable) volume claim templates. VolumeClaimTemplates
// yields exactly one claim template (a default one when spec.storage is
// unset) or, with emptyDir, none; compare against that rather than
// spec.storage.
func (r *ValkeyReconciler) checkStorageSpec(ctx context.Context, valkey *hyperv1.Valkey, existingSts *appsv1.StatefulSet) error {
	logger := log.FromContext(ctx)
	if want := len(resources.VolumeClaimTemplates(valkey)); len(existingSts.Spec.VolumeClaimTemplates) != want {
		err := fmt.Errorf("statefulset has %d volume claim templates, expected %d; volume claim templates cannot be updated in a statefulset",
			len(existingSts.Spec.VolumeClaimTemplates), want)
		logger.Error(err, "unable to update storage in statefulset")
		return err
	}
	if valkey.Spec.EmptyDir != nil {
		// No claim template to compare; a sizeLimit or medium change is
		// rolled out with the pod template.
		return nil
	}
	defaultStorageClass, err := r.defaultStorageClass(ctx)
	if err != nil {
		// Without the default class a claim template that leaves it unset
		// can't be compared reliably; skip the check rather than report a
		// mismatch that isn't there.
		logger.Error(err, "failed to look up the default storage class; skipping the storage spec check")
		return nil
	}
	currentPVCSpec := existingSts.Spec.VolumeClaimTemplates[0].Spec
	definedPVCSpec := resources.DataClaim(valkey).Spec
	if definedPVCSpec.VolumeMode == nil {
		// The default is Filesystem
		fs := corev1.PersistentVolumeFilesystem
		definedPVCSpec.VolumeMode = &fs
	}
	if definedPVCSpec.StorageClassName == nil {
		definedPVCSpec.StorageClassName = &defaultStorageClass
	}
	if currentPVCSpec.StorageClassName == nil {
		currentPVCSpec.StorageClassName = &defaultStorageClass
	}
	// Volume claim templates are immutable. On a mismatch keep the existing
	// ones (copied onto the desired StatefulSet) and carry on, so the rest of
	// the spec and cluster initialization still go through; report the
	// difference in a status condition instead of failing the reconcile.
	r.setStorageCondition(ctx, valkey, currentPVCSpec, definedPVCSpec)
	return nil
}

// dataEmptyDir returns the data volume's emptyDir source, or nil when the
// data volume is a claim.
func dataEmptyDir(sts *appsv1.StatefulSet) *corev1.EmptyDirVolumeSource {
	for _, v := range sts.Spec.Template.Spec.Volumes {
		if v.Name == resources.DataVolumeName {
			return v.EmptyDir
		}
	}
	return nil
}

// exporterChange names what differs between the existing and desired
// metrics containers, or returns "" when nothing does.
func exporterChange(existing, desired []corev1.Container) string {
	find := func(cs []corev1.Container) *corev1.Container {
		for i := range cs {
			if cs[i].Name == resources.Metrics {
				return &cs[i]
			}
		}
		return nil
	}
	have, want := find(existing), find(desired)
	switch {
	case have == nil && want == nil:
		return ""
	case have == nil:
		return "exporter added"
	case want == nil:
		return "exporter removed"
	case have.Image != want.Image:
		return "exporter image"
	case !equality.Semantic.DeepEqual(have.Resources, want.Resources):
		return "exporter resources"
	case !equality.Semantic.DeepEqual(have.Env, want.Env):
		return "exporter env"
	case !equality.Semantic.DeepEqual(have.Command, want.Command):
		return "exporter command"
	case !equality.Semantic.DeepEqual(have.VolumeMounts, want.VolumeMounts):
		return "exporter volumeMounts"
	case !equality.Semantic.DeepEqual(have.SecurityContext, want.SecurityContext):
		return "exporter securityContext"
	}
	return ""
}

// defaultStorageClass returns the default storage class for the cluster, or
// "" when there is none.
func (r *ValkeyReconciler) defaultStorageClass(ctx context.Context) (string, error) {
	storageClassList := &storagev1.StorageClassList{}
	if err := r.List(ctx, storageClassList); err != nil {
		return "", fmt.Errorf("listing storage classes: %w", err)
	}
	for _, sc := range storageClassList.Items {
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" {
			return sc.Name, nil
		}
	}
	return "", nil
}

// ConditionPVCRetentionPolicyApplied reports whether the StatefulSet stores
// spec.persistentVolumeClaimRetentionPolicy. It is False when the API server
// drops the field (the StatefulSetAutoDeletePVC feature gate is off).
const ConditionPVCRetentionPolicyApplied = "PVCRetentionPolicyApplied"

// retentionPolicyDropped reports whether the server was seen dropping the
// retention policy for the current generation of the spec.
func retentionPolicyDropped(valkey *hyperv1.Valkey) bool {
	c := meta.FindStatusCondition(valkey.Status.Conditions, ConditionPVCRetentionPolicyApplied)
	return c != nil && c.Status == metav1.ConditionFalse && c.ObservedGeneration == valkey.Generation
}

// setRetentionPolicyCondition records whether the retention policy took
// effect. A True condition is only written to clear an earlier False one, so
// Valkeys that never hit the problem don't gain a condition.
func (r *ValkeyReconciler) setRetentionPolicyCondition(valkey *hyperv1.Valkey, applied bool) {
	existing := meta.FindStatusCondition(valkey.Status.Conditions, ConditionPVCRetentionPolicyApplied)
	if applied && existing == nil {
		return
	}
	cond := metav1.Condition{
		Type:               ConditionPVCRetentionPolicyApplied,
		Status:             metav1.ConditionTrue,
		Reason:             "Applied",
		Message:            "the StatefulSet stores spec.persistentVolumeClaimRetentionPolicy",
		ObservedGeneration: valkey.Generation,
	}
	if !applied {
		cond.Status = metav1.ConditionFalse
		cond.Reason = "NotSupported"
		cond.Message = "the API server dropped the StatefulSet's persistentVolumeClaimRetentionPolicy " +
			"(is the StatefulSetAutoDeletePVC feature gate off?); volume claims are retained"
	}
	if !meta.SetStatusCondition(&valkey.Status.Conditions, cond) {
		return
	}
	if !applied {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PVCRetentionPolicyIgnored", "Reconcile", "%s", cond.Message)
	}
}

// ConditionStorageSynced reports whether spec.storage matches the
// StatefulSet's volume claim template.
const ConditionStorageSynced = "StorageSynced"

// setStorageCondition records whether spec.storage matches the StatefulSet's
// (immutable) volume claim template. The event and log line are emitted only
// when the condition changes, not on every reconcile.
func (r *ValkeyReconciler) setStorageCondition(ctx context.Context, valkey *hyperv1.Valkey, current, defined corev1.PersistentVolumeClaimSpec) {
	logger := log.FromContext(ctx)

	cond := metav1.Condition{
		Type:               ConditionStorageSynced,
		Status:             metav1.ConditionTrue,
		Reason:             "Matches",
		Message:            "spec.storage matches the StatefulSet's volume claim template",
		ObservedGeneration: valkey.Generation,
	}
	inSync := cmp.Equal(current, defined)
	if !inSync {
		cond.Status = metav1.ConditionFalse
		cond.Reason = "VolumeClaimTemplateImmutable"
		cond.Message = "spec.storage differs from the StatefulSet's volume claim template, which cannot be changed; the existing storage is kept"
	}
	if !meta.SetStatusCondition(&valkey.Status.Conditions, cond) {
		return
	}
	if !inSync {
		logger.Info("storage spec differs from the statefulset's volume claim template, which cannot be changed; keeping the existing storage",
			"diff", cmp.Diff(current, defined))
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "StorageSpecChanged", "Reconcile", "%s",
			fmt.Sprintf("spec.storage differs from StatefulSet %s/%s; volume claim templates are immutable, so the existing storage is kept (see operator logs for the diff)",
				valkey.Namespace, valkey.Name))
	}
}

// UncachedObjects are the types the manager's client reads straight from the
// API server. A cached read would start a cluster-wide informer for each type
// on first use, and while that informer can't sync (missing list/watch RBAC,
// say) every read blocks for good instead of returning an error. See #404.
//
// Some of them are still watched (see ownedKinds): on metadata only, through
// informers that only list the operator's own objects (see CacheByObject).
// Reads never go through those informers, so a user's Secret, which carries
// none of the operator's labels, is still found.
func UncachedObjects() []client.Object {
	return []client.Object{
		&corev1.Pod{},
		&corev1.Node{},
		&corev1.Service{},
		&corev1.PersistentVolumeClaim{},
		&corev1.Secret{},
		&corev1.ConfigMap{},
		&corev1.ServiceAccount{},
		&appsv1.Deployment{},
		&policyv1.PodDisruptionBudget{},
		// Watched on metadata only (ownNetworkPolicies); reads still go
		// straight to the API server.
		&networkingv1.NetworkPolicy{},
		&storagev1.StorageClass{},
		&certv1.Certificate{},
		&certv1.Issuer{},
		&certv1.ClusterIssuer{},
		&monitoringv1.ServiceMonitor{},
	}
}

// managedByLabel selects the objects the operator creates for a Valkey: every
// one of them carries labels(valkey), which sets it.
var managedByLabel = k8slabels.SelectorFromSet(k8slabels.Set{resources.LabelName: resources.Valkey})

// ownedKinds are the kinds of the Valkey's children that are watched on
// metadata only, so that a change to one (an edit, a deletion) is repaired
// at once instead of at the next periodic reconcile.
func ownedKinds() []client.Object {
	return []client.Object{
		&corev1.Service{},
		&corev1.ConfigMap{},
		&corev1.Secret{},
		&policyv1.PodDisruptionBudget{},
		&appsv1.Deployment{},
	}
}

// CacheByObject scopes the informers of ownedKinds to the operator's own
// objects, so the operator does not hold the metadata of every Service,
// ConfigMap and Secret in the cluster.
func CacheByObject() map[client.Object]cache.ByObject {
	by := map[client.Object]cache.ByObject{}
	for _, obj := range ownedKinds() {
		by[obj] = cache.ByObject{Label: managedByLabel}
	}
	return by
}

// SetupWithManager sets up the controller with the Manager.
func (r *ValkeyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Only spec (generation), label and annotation changes of the Valkey
	// itself trigger a reconcile. Its status, which the reconcile writes,
	// does not: reacting to that would reconcile again after every write.
	// Annotations carry requests such as hibernation; labels are copied to
	// the children.
	b := ctrl.NewControllerManagedBy(mgr).
		For(&hyperv1.Valkey{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.AnnotationChangedPredicate{},
			predicate.LabelChangedPredicate{},
		))).
		// Owning the StatefulSet means pods becoming ready (or going away)
		// trigger a reconcile; without it a half-finished scale-up had
		// nothing to retry it.
		Owns(&appsv1.StatefulSet{})
	for _, obj := range ownedKinds() {
		b = b.Owns(obj, builder.OnlyMetadata)
	}
	b, err := watchServicePasswords(b, mgr)
	if err != nil {
		return err
	}
	return ownNetworkPolicies(b, mgr.GetRESTMapper()).
		// A member Valkey shares its name with its ValkeyGlobal.
		// Only spec changes (and creation and deletion) matter: the operator
		// writes the status itself, and reacting to that would reconcile in a
		// loop with no backoff.
		Watches(&hyperv1.ValkeyGlobal{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []reconcile.Request {
				return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(obj)}}
			}), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A reshard can keep one reconcile busy for a while; don't let it
		// stall every other Valkey in the cluster.
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

// logClusterDetails logs the details of the cluster node configuration
func logClusterDetails(ctx context.Context, vClient valkeyClient.Client) error {
	logger := log.FromContext(ctx)

	nodes, err := vClient.Do(ctx, vClient.B().ClusterNodes().Build()).ToString()
	if err != nil {
		return err
	}

	for _, node := range strings.Split(nodes, "\n") {
		if node == "" {
			continue
		}
		parts := strings.Split(node, " ")
		if len(parts) < 8 {
			logger.Info("skipping invalid node entry", "entry", node)
			continue
		}

		nodeID := strings.Replace(parts[0], "txt:", "", 1)
		address := parts[1]
		role := parts[2]
		flags := parts[3]
		slotRange := parts[8:]

		logger.Info("cluster node details",
			"nodeID", nodeID,
			"address", address,
			"role", role,
			"flags", flags,
			"slotRange", slotRange,
		)
	}
	return nil
}
