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
	"hyperspike.io/valkey-operator/internal/cluster"
	"hyperspike.io/valkey-operator/internal/resources"
)

var _ reconcile.Reconciler = &ValkeyReconciler{}

// errClusterNotReady signals a transient state: callers requeue rather than
// fail.
var errClusterNotReady = cluster.ErrNotReady

func notReadyf(format string, args ...any) error { return cluster.NotReadyf(format, args...) }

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
	// dial replaces the connections to the nodes in tests.
	dial cluster.Dialer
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
	ctx, endSession := withSession(ctx)
	defer endSession()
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
		password, err := r.upsertSecret(ctx, valkey)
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
			return requeueFor(err), nil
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
		if err = r.reconcileTopology(ctx, valkey); err != nil {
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
		if err = r.reconcileTopology(ctx, valkey); err != nil {
			return r.requeueIfNotReady(ctx, valkey, err)
		}
	}
	if err = r.checkHealth(ctx, valkey); err != nil {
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
				return requeueFor(err), nil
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
			return requeueFor(err), nil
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
	return requeueFor(err), nil
}

// requeueFor returns when to come back for a transient state: when it says,
// or after 5 seconds.
func requeueFor(err error) ctrl.Result {
	// 0 would mean not to come back at all.
	return ctrl.Result{RequeueAfter: max(cluster.RetryAfter(err, 5*time.Second), time.Millisecond)}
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

// hostZones looks up the zone of each host the pods run on. Zones only
// refine how replicas are paired with primaries, so a host that can't be read
// (no RBAC on nodes, say) is left out instead of failing the reconcile.
func (r *ValkeyReconciler) hostZones(ctx context.Context, pods []corev1.Pod) map[string]string {
	c := &r.zones
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]zoneEntry{}
	}
	now := time.Now()
	zones := map[string]string{}
	for i := range pods {
		host := pods[i].Spec.NodeName
		if host == "" {
			continue
		}
		if _, seen := zones[host]; seen {
			continue
		}
		if e, ok := c.entries[host]; ok && now.Before(e.expires) {
			zones[host] = e.zone
			continue
		}
		zone := ""
		k8sNode := &corev1.Node{}
		if err := r.Get(ctx, types.NamespacedName{Name: host}, k8sNode); err != nil {
			logger := log.FromContext(ctx)
			if !c.warned {
				// Say it once loudly: without zones, replicas are only
				// spread across hosts, not zones.
				c.warned = true
				logger.Info("cannot read node zones; zone-aware replica placement is off", "node", host, "error", err.Error())
			} else {
				logger.V(1).Info("cannot read node zone", "node", host, "error", err.Error())
			}
		} else {
			zone = k8sNode.Labels[corev1.LabelTopologyZone]
		}
		zones[host] = zone
		c.entries[host] = zoneEntry{zone: zone, expires: now.Add(zoneTTL)}
	}
	return zones
}

// valkeyDialTimeout bounds connecting to a node.
const valkeyDialTimeout = 5 * time.Second

// valkeyCommandTimeout bounds how long a connection waits on a write, or on a
// node that answers neither a command nor the keep-alive PING, before the
// command fails. It is valkey-go's default today, pinned so an upgrade can't
// change it, and matches the longest a MIGRATE batch may stall
// the source node (migrateTimeoutMs in internal/cluster).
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
		sessionFrom(ctx).changed()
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
		sessionFrom(ctx).changed()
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
