package resources

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"github.com/google/go-cmp/cmp"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

var update = flag.Bool("update", false, "rewrite testdata/*.yaml from the builders")

// goldenCase is a Valkey and what its objects depend on besides it.
type goldenCase struct {
	spec     hyperv1.ValkeySpec
	global   *Global
	domains  []string
	revision string
	surge    bool
}

func goldenCases() map[string]goldenCase {
	cpu := &corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2")}}
	return map[string]goldenCase{
		"cluster":    {surge: true, spec: hyperv1.ValkeySpec{Shards: 3, Replicas: 1}},
		"standalone": {spec: hyperv1.ValkeySpec{Standalone: true, Shards: 3, AnonymousAuth: true}},
		// Everything that adds to the pods, at once.
		"full": {revision: "rev1", spec: hyperv1.ValkeySpec{
			Shards: 3, Image: "valkey:custom", TLS: true, IssuerRef: &hyperv1.IssuerRef{Name: "ca", Kind: "ClusterIssuer"},
			ClusterDomain: "my.domain", ServiceMonitor: true, PrometheusLabels: map[string]string{"release": "prometheus"},
			ExporterImage: "exporter:custom", ExporterResources: cpu, Resources: cpu, VolumePermissions: true,
			Storage: &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"mine": "kept"}},
				Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("fast")}},
			PersistentVolumeClaimRetentionPolicy: &hyperv1.PVCRetentionPolicy{WhenScaled: "Delete"},
			Modules:                              []hyperv1.ModuleConfig{{Path: "/mod.so", Args: []string{"a", "b"}}},
			ExtraConfig:                          "maxmemory 1gb",
			ServicePassword:                      &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "mine"}, Key: "pw"},
			NodeSelector:                         map[string]string{"disk": "ssd"},
			Tolerations:                          []corev1.Toleration{{Key: "dedicated"}},
			TopologySpreadConstraints:            []corev1.TopologySpreadConstraint{{MaxSkew: 1, TopologyKey: corev1.LabelTopologyZone}},
			ImagePullSecrets:                     []corev1.LocalObjectReference{{Name: "pull"}},
			TerminationGracePeriodSeconds:        ptr.To[int64](20),
		}},
		"platform-emptydir": {spec: hyperv1.ValkeySpec{Shards: 1, PlatformManagedSecurityContext: true,
			EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}, ClusterPreferredEndpointType: "hostname"}},
		"loadbalancer": {spec: hyperv1.ValkeySpec{Shards: 2, ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: LoadBalancer,
			LoadBalancer: &hyperv1.LoadBalancerSettings{Annotations: map[string]string{"lb": "internal"}}}}},
		"proxy": {spec: hyperv1.ValkeySpec{Standalone: true, ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: "Proxy"}}},
		"proxy-tls": {spec: hyperv1.ValkeySpec{Shards: 2, TLS: true, IssuerRef: &hyperv1.IssuerRef{Name: "ca"},
			ExternalAccess: &hyperv1.ExternalAccess{Enabled: true, Type: "Proxy", IssuerRef: &hyperv1.IssuerRef{Name: "public"},
				Proxy: &hyperv1.ProxySettings{Image: "envoy:custom", Replicas: ptr.To[int32](2), Hostname: "cache.example.com",
					Annotations: map[string]string{"lb": "external"}}}}},
		"global": {global: &Global{LocalDomain: "east.vk-headless.ns.svc.clusterset.local"},
			domains: []string{"*.east.vk-headless.ns.svc.clusterset.local", "*.west.vk-headless.ns.svc.clusterset.local"},
			spec:    hyperv1.ValkeySpec{Shards: 3, TLS: true, Global: &hyperv1.GlobalMembership{Member: "east"}}},
		// The operator's failover: one primary and two replicas.
		"standalone-replicas": {spec: hyperv1.ValkeySpec{Standalone: true, Replicas: 2, TLS: true, IssuerRef: &hyperv1.IssuerRef{Name: "ca"}}},
		"sentinel": {spec: hyperv1.ValkeySpec{Standalone: true, Replicas: 2, TLS: true, IssuerRef: &hyperv1.IssuerRef{Name: "ca"},
			ServiceMonitor: true, Sentinel: &hyperv1.SentinelSpec{Replicas: ptr.To[int32](3)}}},
		"global-loadbalancer": {global: &Global{LocalDomain: "east.vk-headless.ns.svc.clusterset.local", LoadBalancer: true},
			spec: hyperv1.ValkeySpec{Shards: 3, Global: &hyperv1.GlobalMembership{Member: "east"}}},
	}
}

// TestGolden compares every object of a set of Valkeys with testdata. A
// change to the StatefulSet's pod template there is a change that can restart
// the pods of running Valkeys. Run with -update to accept one.
func TestGolden(t *testing.T) {
	t.Setenv("CLUSTER_DOMAIN", "")
	for name, c := range goldenCases() {
		t.Run(name, func(t *testing.T) {
			vk := &hyperv1.Valkey{Spec: c.spec, ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns",
				Labels:      map[string]string{"team": "a", "applyset.kubernetes.io/part-of": "x"},
				Annotations: map[string]string{"note": "b", "applyset.kubernetes.io/id": "x"}}}
			before := vk.DeepCopy()
			got := render(t, objects(t, vk, c))
			if !equality.Semantic.DeepEqual(before, vk) {
				t.Errorf("a builder changed the Valkey: %s", cmp.Diff(before, vk))
			}

			file := filepath.Join("testdata", name+".yaml")
			if *update {
				if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("%s differs (-want +got); run `go test ./internal/resources -update` to accept:\n%s", file, diff)
			}
		})
	}
}

// objects builds what the reconciler would for the Valkey.
func objects(t *testing.T, vk *hyperv1.Valkey, c goldenCase) []any {
	t.Helper()
	cm, err := ConfigMap(vk, PersistenceConf{Save: "900 1", AppendOnly: "no", AppendFsync: "everysec"})
	if err != nil {
		t.Fatal(err)
	}
	// valkey.conf is mostly comments, and the scripts are files already.
	for k, v := range cm.Data {
		if k != "valkey.conf" {
			cm.Data[k] = fmt.Sprintf("(%d bytes)", len(v))
			continue
		}
		var directives []string
		for _, l := range strings.Split(v, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				directives = append(directives, l)
			}
		}
		cm.Data[k] = strings.Join(directives, "\n") + "\n"
	}
	sts := StatefulSet(vk, StatefulSetOptions{
		Config: &globalcfg.Config{ValkeyImage: "valkey:default", SidecarImage: "sidecar:default"},
		Global: c.global, PasswordRevision: c.revision})
	out := []any{cm, ServiceAccount(vk), ClientService(vk), HeadlessService(vk), PodDisruptionBudget(vk), sts}
	if !vk.Spec.AnonymousAuth && vk.Spec.ServicePassword == nil {
		out = append(out, PasswordSecret(vk, "pw"))
	}
	if vk.Spec.ServiceMonitor {
		out = append(out, MetricsService(vk), ServiceMonitor(vk))
	}
	if vk.Spec.TLS {
		out = append(out, Certificate(vk, c.domains...))
	}
	switch ea := vk.Spec.ExternalAccess; {
	case ea == nil:
	case ea.Type == LoadBalancer:
		for i := range int(ShardCount(vk)) {
			out = append(out, ExternalService(vk, i))
		}
	default:
		if vk.Spec.TLS {
			out = append(out, ProxyCertificate(vk))
		}
		out = append(out, ProxySecret(vk, "new-pw", "old-pw"), ProxyService(vk), ProxyDeployment(vk))
	}
	if c.surge {
		out = append(out, SurgeService(vk), SurgeStatefulSet(vk, &sts.Spec.Template, 3))
	}
	if OperatorFailover(vk) {
		out = append(out, ServerReplicasService(vk), SentinelStateConfigMap(vk, ServerHost(vk, 1)))
	}
	if Sentinel(vk) {
		conf := SentinelConfigSecret(vk, "pw", "", "sentinel-pw", "exporter-pw")
		haproxy := HAProxyConfigSecret(vk, "sentinel-pw")
		cfg := &globalcfg.Config{ValkeyImage: "valkey:default", SidecarImage: "sidecar:default"}
		out = append(out, SentinelService(vk), SentinelHeadlessService(vk), conf,
			SentinelStatefulSet(vk, cfg, "101"),
			SentinelPodDisruptionBudget(vk), ReplicasService(vk), haproxy, HAProxyDeployment(vk, "102"),
			HAProxyPodDisruptionBudget(vk), SentinelMetricsService(vk), HAProxyMetricsService(vk),
			SentinelStateConfigMap(vk, ServerHost(vk, 1)))
	}
	return out
}

// render prints the objects as YAML, with Secret data in the clear.
func render(t *testing.T, objs []any) string {
	t.Helper()
	var b strings.Builder
	for _, o := range objs {
		kind := strings.TrimPrefix(fmt.Sprintf("%T", o), "*v1.")
		if s, ok := o.(*corev1.Secret); ok {
			s.StringData = map[string]string{}
			for k, v := range s.Data {
				s.StringData[k] = string(v)
			}
			s.Data = nil
		}
		y, err := yaml.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "---\n# %s\n%s", kind, y)
	}
	return b.String()
}
