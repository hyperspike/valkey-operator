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
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	valkeyClient "github.com/valkey-io/valkey-go"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8svalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/events"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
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
	// StatefulSets reads the StatefulSets of every Valkey from the manager's
	// cache, which Owns fills anyway (see upgrading). Unset (in tests), the
	// Client is used.
	StatefulSets client.Reader

	// zones caches each Kubernetes node's zone label (see hostZones).
	zones zoneCache
	// failovers times the planned failovers of rollouts (see handOffPrimary).
	failovers failoverTracker
	// lostPrimaries times how long the primaries of OperatorFailover
	// Valkeys have been missing (see superviseFailover).
	lostPrimaries lostPrimaries
	// spreads times the failover spreadPrimaries started last, and holds
	// back the replicas whose promotion did not land.
	spreads spreadTracker
	// nodeProbes throttles the status.nodes probes (see refreshNodeStatus).
	nodeProbes nodeProbeTracker
	// places are the places in an operator upgrade this operator took lately
	// (see admitTemplate).
	places placeClaims
	// dial replaces the connections to the nodes in tests.
	dial cluster.Dialer
	// sentinelDial replaces the connections to the Sentinels in tests.
	sentinelDial sentinelDialer
	// sentinelResets times the Sentinels' resets (see resetSentinel).
	sentinelResets sentinelResets
}

// zoneTTL is how long a node's zone label is trusted before it is read again.
// zoneStale is how long a zone read before is kept while reads fail: past
// it, the zone is unknown, not kept from a read that might never succeed.
const (
	zoneTTL   = 10 * time.Minute
	zoneStale = 3 * zoneTTL
)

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
	// read is when zone was last read from the node.
	read time.Time
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeys/finalizers,verbs=update
// +kubebuilder:rbac:groups=cert-manager.io,resources=clusterissuers;issuers,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;patch;delete
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups="apps",resources=statefulsets;deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=monitoring.coreos.com,resources=servicemonitors,verbs=get;list;watch;create;update;patch;delete

// Reconcile drives the Valkey cluster described by the CR towards its desired
// state, in phases (see phases.go).
//
// The status is written once, when the reconcile ends (see status.go).
func (r *ValkeyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	valkey := &hyperv1.Valkey{}
	if err := r.Get(ctx, req.NamespacedName, valkey); err != nil {
		if apierrors.IsNotFound(err) {
			deleteValkeyMetrics(req.NamespacedName)
			r.spreads.forget(req.NamespacedName)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	ctx, scope := newScope(ctx, valkey)
	defer scope.close()
	if paused, err := r.reconcilePause(ctx, valkey); err != nil || paused {
		if apierrors.IsNotFound(err) {
			// Deleted since the Get: see finishStatus.
			deleteValkeyMetrics(req.NamespacedName)
			r.spreads.forget(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		// Only the Paused condition may be unwritten, and no gauge reads it.
		recordValkeyMetrics(valkey)
		return ctrl.Result{}, err
	}
	if err := r.validateValkeySpec(valkey); err != nil {
		// Retrying cannot fix a spec: wait for the next edit.
		scope.status.invalid = err.Error()
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "InvalidSpec", "Reconcile", "%s", err.Error())
		return r.finishStatus(ctx, valkey, ctrl.Result{}, reconcile.TerminalError(err))
	}
	res, err := r.reconcileValkey(ctx, scope)
	return r.finishStatus(ctx, valkey, res, err)
}

// isShrinking reports whether the desired pod count is below the current one.
func (r *ValkeyReconciler) isShrinking(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	st, err := r.loadWorkload(ctx, valkey)
	if err != nil || st == nil {
		return false, err
	}
	size := st.size
	if st.sts != nil {
		// Hibernated: the size it wakes at (see hibernatedReplicasAnnotation).
		size = max(size, hibernatedReplicas(st.sts))
	}
	return size > resources.PodCount(valkey), nil
}

// maxStatefulSetName is the longest name a StatefulSet can have for its
// controller-revision-hash label, <name>-<hash>, to fit 63 characters.
const maxStatefulSetName = 52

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

	if resources.PerNode(valkey) {
		// The StatefulSet controller labels a StatefulSet's revisions and
		// pods with <statefulset>-<hash>, at most 63 characters: the top
		// node's StatefulSet, <name>-<i>, can have at most 52.
		top := resources.NodeName(valkey, int(resources.PodCount(valkey))-1)
		if len(top) > maxStatefulSetName {
			return fmt.Errorf("StatefulSet %s of the top node is longer than %d characters: shorten the name", top, maxStatefulSetName)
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
	tls, err := r.readyCertificateSecret(ctx, valkey.Namespace, valkey.Name)
	if err != nil || tls == nil {
		return "", err
	}
	return string(tls.Data["ca.crt"]), nil
}

// readyCertificateSecret returns the Secret of a cert-manager Certificate
// once it is Ready, or nil before.
func (r *ValkeyReconciler) readyCertificateSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	cert := &certv1.Certificate{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, cert); err != nil {
		return nil, fmt.Errorf("getting Certificate %s: %w", name, err)
	}
	if !slices.ContainsFunc(cert.Status.Conditions, func(c certv1.CertificateCondition) bool {
		return c.Type == certv1.CertificateConditionReady && c.Status == cmetav1.ConditionTrue
	}) {
		return nil, nil
	}
	tls := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: cert.Spec.SecretName}, tls); err != nil {
		return nil, fmt.Errorf("getting the TLS Secret %s: %w", cert.Spec.SecretName, err)
	}
	return tls, nil
}

func (r *ValkeyReconciler) GetPassword(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	if valkey.Spec.ServicePassword != nil {
		return r.getServicePassword(ctx, valkey)
	}

	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name}, secret); err != nil {
		return "", fmt.Errorf("getting the password Secret %s: %w", valkey.Name, err)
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
		// A lookup that fails keeps the zone read before, for up to
		// zoneStale: an API hiccup should not make a node's zone unknown
		// for zoneTTL, which would switch how the primaries are spread
		// back and forth (see cluster.SpreadPrimaries). A node that is
		// gone has no zone.
		prev := c.entries[host]
		e := zoneEntry{expires: now.Add(zoneTTL)}
		k8sNode := &corev1.Node{}
		if err := r.Get(ctx, types.NamespacedName{Name: host}, k8sNode); err != nil {
			if !apierrors.IsNotFound(err) && now.Sub(prev.read) < zoneStale {
				e.zone, e.read = prev.zone, prev.read
			}
			logger := log.FromContext(ctx)
			if !c.warned {
				// Say it once loudly: without zones, replicas are only
				// spread across hosts, not zones.
				c.warned = true
				logger.Info("cannot read node zones; zone-aware replica placement is off", "Node", klog.KRef("", host), "error", err.Error())
			} else {
				logger.V(1).Info("cannot read node zone", "Node", klog.KRef("", host), "error", err.Error())
			}
		} else {
			e.zone, e.read = k8sNode.Labels[corev1.LabelTopologyZone], now
		}
		zones[host] = e.zone
		c.entries[host] = e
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
	opt := valkeyClient.ClientOption{
		// Spelled out rather than left to the library's defaults: a node
		// that stops answering must fail the command, not hold the reconcile
		// until ReconciliationTimeout, and every Valkey queued behind it.
		Dialer:           net.Dialer{Timeout: valkeyDialTimeout},
		ConnWriteTimeout: valkeyCommandTimeout,
	}
	if !valkey.Spec.AnonymousAuth {
		var err error
		opt.Username, opt.Password, err = r.operatorCredentials(ctx, valkey)
		if err != nil {
			return opt, fmt.Errorf("getting the password: %w", err)
		}
	}

	if valkey.Spec.TLS {
		ca, err := r.getCACertificate(ctx, valkey)
		if err != nil {
			return opt, err
		}
		if ca == "" {
			return opt, fmt.Errorf("ca certificate not ready")
		}
		certpool, err := x509.SystemCertPool()
		if err != nil {
			return opt, fmt.Errorf("loading the system certificate pool: %w", err)
		}
		certpool.AppendCertsFromPEM([]byte(ca))
		opt.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    certpool,
			ServerName: valkey.Name,
		}
		if valkey.Spec.TLSClientAuth != nil {
			secret, err := r.readyCertificateSecret(ctx, valkey.Namespace, resources.OperatorClientCertificateName(valkey))
			if err != nil {
				return opt, err
			}
			if secret == nil {
				return opt, fmt.Errorf("the operator's client certificate is not ready")
			}
			cert, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
			if err != nil {
				return opt, fmt.Errorf("loading the operator's client certificate: %w", err)
			}
			if err := verifyClientCertificate(cert, ca); err != nil {
				// Signed by another CA: the CA was replaced, or the Secret
				// outlived an earlier Valkey of the same name. cert-manager
				// calls such a Secret Ready and keeps it until it renews,
				// while the nodes refuse it; deleting it makes cert-manager
				// issue a new one at once.
				if derr := r.Delete(ctx, secret); derr != nil && !apierrors.IsNotFound(derr) {
					return opt, fmt.Errorf("deleting the operator's stale client certificate: %w", derr)
				}
				r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "ClientCertificateReissued", "Reissue",
					"Deleted the operator's client certificate %s so cert-manager issues it again: %v", secret.Name, err)
				return opt, fmt.Errorf("the operator's client certificate is being issued again: %w", err)
			}
			opt.TLSConfig.Certificates = []tls.Certificate{cert}
		}
	}
	return opt, nil
}

// verifyClientCertificate checks that cert is a client certificate the
// nodes, which trust caPEM, accept.
func verifyClientCertificate(cert tls.Certificate, caPEM string) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("no CA certificate to verify it with")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return err
		}
	}
	inter := x509.NewCertPool()
	for _, c := range cert.Certificate[1:] {
		if ic, err := x509.ParseCertificate(c); err == nil {
			inter.AddCert(ic)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// setClusterAnnounceIp makes every node announce its LoadBalancer IP. A node
// that already does is left alone, so a settled cluster costs one CONFIG GET
// per node and raises no events. Services still waiting for an address are a
// transient state (errClusterNotReady); anything else is a real error.
func (r *ValkeyReconciler) setClusterAnnounceIp(ctx context.Context, valkey *hyperv1.Valkey) error {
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
			return fmt.Errorf("announcing the LoadBalancer IP of pod %s: %w", podName, err)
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
		i, err := strconv.Atoi(index)
		if err != nil {
			continue
		}
		ingress := svc.Status.LoadBalancer.Ingress
		if len(ingress) == 0 || (ingress[0].IP == "" && ingress[0].Hostname == "") {
			return nil, svc.Name
		}
		if ingress[0].IP == "" {
			continue
		}
		ips[resources.PodName(valkey, i)] = ingress[0].IP
	}
	return ips, ""
}

func (r *ValkeyReconciler) getServicePassword(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	secret := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: resources.PasswordSecretName(valkey)}, secret)
	if err != nil {
		return "", fmt.Errorf("getting the password Secret %s: %w", resources.PasswordSecretName(valkey), err)
	}
	if secret.Data == nil {
		return "", fmt.Errorf("secret %s/%s is empty", valkey.Namespace, resources.PasswordSecretName(valkey))
	}
	if secret.Data[resources.PasswordSecretKey(valkey)] == nil {
		return "", fmt.Errorf("key %s is empty in secret %s/%s", resources.PasswordSecretKey(valkey), valkey.Namespace, resources.PasswordSecretName(valkey))
	}
	return string(secret.Data[resources.PasswordSecretKey(valkey)]), nil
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
		// Watched in full (Owns), but read live: what is applied (the
		// partition that holds a rollout, the replicas of a shrink) is
		// computed from what is there, and a forced apply has no conflict to
		// catch a stale read with.
		&appsv1.StatefulSet{},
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

// CacheNamespaces limits a cache to the namespaces the operator works in. Nil
// (every namespace) when there are none.
func CacheNamespaces(namespaces []string) map[string]cache.Config {
	if len(namespaces) == 0 {
		return nil
	}
	out := map[string]cache.Config{}
	for _, ns := range namespaces {
		out[ns] = cache.Config{}
	}
	return out
}

// CacheByObject scopes the informers of ownedKinds to the operator's own
// objects, so the operator does not hold the metadata of every Service,
// ConfigMap and Secret in the cluster.
//
// In a namespace-scoped operator the manager's DefaultNamespaces apply to
// them too.
func CacheByObject() map[client.Object]cache.ByObject {
	by := map[client.Object]cache.ByObject{}
	for _, obj := range ownedKinds() {
		by[obj] = cache.ByObject{Label: managedByLabel}
	}
	// The backup Jobs, which carry the label too.
	by[&batchv1.Job{}] = cache.ByObject{Label: managedByLabel}
	return by
}

// podStopping passes the update that marks a pod with a role for deletion.
var podStopping = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectNew.GetLabels()[resources.RoleLabel] == "" {
			return false
		}
		return e.ObjectOld.GetDeletionTimestamp() == nil && e.ObjectNew.GetDeletionTimestamp() != nil
	},
}

// SetupWithManager sets up the controller with the Manager.
func (r *ValkeyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Create, Update and Patch name the same field manager as Apply does,
	// instead of the binary's name.
	r.Client = client.WithFieldOwner(r.Client, fieldManager)
	if r.StatefulSets == nil {
		r.StatefulSets = mgr.GetCache()
	}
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
	var namespaces []string
	if r.GlobalConfig != nil {
		namespaces = r.GlobalConfig.WatchNamespaces
	}
	b, err := watchServicePasswords(b, mgr, namespaces)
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
		// The primary's pod of a standalone Valkey with replicas starting
		// to stop: its preStop hook waits for the operator to hand it over
		// (see superviseFailover). Only the pods the operator has given a
		// role, which no other Valkey's have, and only that moment: a pod
		// that becomes Ready or goes away already changes its StatefulSet.
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []reconcile.Request {
				name := obj.GetLabels()["app.kubernetes.io/instance"]
				if name == "" {
					return nil
				}
				return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: obj.GetNamespace(), Name: name}}}
			}), builder.WithPredicates(podStopping)).
		// A ValkeyUser is a line of the Valkey's ACL file (see acl.go).
		Watches(&hyperv1.ValkeyUser{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []reconcile.Request {
				u, ok := obj.(*hyperv1.ValkeyUser)
				if !ok {
					return nil
				}
				return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.ValkeyRef.Name}}}
			}), builder.WithPredicates(valkeyUserRendered)).
		// A reshard can keep one reconcile busy for a while; don't let it
		// stall every other Valkey in the cluster.
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}
