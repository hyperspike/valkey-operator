package resources

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func sentinelValkey(tls, anonymous bool) *hyperv1.Valkey {
	return &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "ns", UID: "uid-1"},
		Spec: hyperv1.ValkeySpec{
			Shards: 3, Standalone: true, Replicas: 2, TLS: tls, AnonymousAuth: anonymous,
			Sentinel: &hyperv1.SentinelSpec{},
		},
	}
}

func TestSentinelCounts(t *testing.T) {
	vk := sentinelValkey(false, false)
	if ShardCount(vk) != 1 || ReplicaCount(vk) != 2 || PodCount(vk) != 3 {
		t.Errorf("shards, replicas, pods = %d, %d, %d; want 1, 2, 3", ShardCount(vk), ReplicaCount(vk), PodCount(vk))
	}
	if SentinelReplicas(vk) != 3 || SentinelQuorum(vk) != 2 || SentinelMasterName(vk) != "mymaster" {
		t.Errorf("sentinels, quorum, master = %d, %d, %q", SentinelReplicas(vk), SentinelQuorum(vk), SentinelMasterName(vk))
	}
	vk.Spec.Sentinel.Replicas = ptr.To[int32](5)
	if SentinelQuorum(vk) != 3 {
		t.Errorf("quorum of 5 = %d, want 3", SentinelQuorum(vk))
	}
	vk.Spec.Sentinel.Quorum = ptr.To[int32](4)
	if SentinelQuorum(vk) != 4 {
		t.Errorf("quorum = %d, want 4", SentinelQuorum(vk))
	}
	// A standalone server without sentinel still has no replicas.
	vk.Spec.Sentinel = nil
	if ReplicaCount(vk) != 0 || PodCount(vk) != 1 {
		t.Errorf("standalone: replicas, pods = %d, %d; want 0, 1", ReplicaCount(vk), PodCount(vk))
	}
}

func TestSentinelHosts(t *testing.T) {
	vk := sentinelValkey(false, false)
	if got, want := ServerHost(vk, 1), "vk-1.vk-headless.ns.svc.cluster.local"; got != want {
		t.Errorf("ServerHost = %q, want %q", got, want)
	}
	if got, want := SentinelHost(vk, 2), "vk-sentinel-2.vk-sentinel-headless.ns.svc.cluster.local"; got != want {
		t.Errorf("SentinelHost = %q, want %q", got, want)
	}
	// sentinel.sh hashes SENTINEL_ID_SALT/POD_NAME with sha1sum: 40 hex digits.
	if got := SentinelID(vk, "vk-sentinel-0"); len(got) != 40 {
		t.Errorf("SentinelID = %q, want 40 hex digits", got)
	}
	if SentinelID(vk, "vk-sentinel-0") == SentinelID(vk, "vk-sentinel-1") {
		t.Error("two Sentinels have the same ID")
	}
	env := SentinelEnv(vk)
	for _, want := range []string{
		"VALKEY_SENTINEL_MASTER=mymaster\n",
		"VALKEY_SENTINEL_QUORUM=2\n",
		"VALKEY_PRIMARY_DEFAULT=vk-0.vk-headless.ns.svc.cluster.local\n",
		`VALKEY_SERVER_HOSTS="vk-0.vk-headless.ns.svc.cluster.local vk-1.vk-headless.ns.svc.cluster.local vk-2.vk-headless.ns.svc.cluster.local"`,
		"VALKEY_SERVER_SUFFIX=vk-headless.ns.svc.cluster.local\n",
		"VALKEY_SENTINEL_SUFFIX=vk-sentinel-headless.ns.svc.cluster.local\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("sentinel.env lacks %q:\n%s", want, env)
		}
	}
}

func TestSentinelConfig(t *testing.T) {
	for _, tc := range []struct {
		name           string
		tls, anonymous bool
		want, absent   []string
	}{
		{name: "auth", want: []string{
			"port 26379\n", `requirepass "pw"`, "user _sentinel on " + PasswordHash("spw") + " ",
			"sentinel sentinel-user _sentinel\n", `sentinel sentinel-pass "spw"`,
			"sentinel resolve-hostnames yes\n", "sentinel announce-hostnames yes\n",
		}, absent: []string{"tls-port"}},
		{name: "anonymous", anonymous: true, absent: []string{"requirepass", "user _sentinel", "sentinel-pass"}},
		{name: "tls", tls: true, want: []string{
			"port 0\ntls-port 26379\n", "tls-replication yes\n", "tls-auth-clients no\n", "tls-ca-cert-file /etc/valkey/certs/ca.crt\n",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk := sentinelValkey(tc.tls, tc.anonymous)
			sec := SentinelConfigSecret(vk, "pw", "spw")
			conf, mon := string(sec.Data["sentinel.conf"]), string(sec.Data["monitor.conf"])
			for _, w := range tc.want {
				if !strings.Contains(conf, w) {
					t.Errorf("sentinel.conf lacks %q:\n%s", w, conf)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(conf+mon, a) {
					t.Errorf("config has %q:\n%s%s", a, conf, mon)
				}
			}
			if !strings.Contains(mon, "sentinel down-after-milliseconds mymaster 10000\n") {
				t.Errorf("monitor.conf lacks down-after-milliseconds:\n%s", mon)
			}
			if !tc.anonymous && !strings.Contains(mon, `sentinel auth-pass mymaster "spw"`) {
				t.Errorf("monitor.conf lacks auth-pass:\n%s", mon)
			}
			if sec.Labels["app.kubernetes.io/component"] != ValkeySentinel {
				t.Errorf("component label = %q", sec.Labels["app.kubernetes.io/component"])
			}
		})
	}
	// A password change restarts the Sentinels: their template carries the
	// config's hash.
	vk := sentinelValkey(false, false)
	if SecretHash(SentinelConfigSecret(vk, "a", "s")) == SecretHash(SentinelConfigSecret(vk, "b", "s")) {
		t.Error("the config hash does not change with the password")
	}
}

// TestHAProxyConfig renders haproxy.cfg. Set HAPROXY_DUMP_DIR to also write
// it out, then check it with `haproxy -c -f <file>` when bumping
// DefaultHAProxyImage.
func TestHAProxyConfig(t *testing.T) {
	for _, tc := range []struct {
		name           string
		tls, anonymous bool
	}{{"auth", false, false}, {"tls", true, false}, {"anonymous", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			vk := sentinelValkey(tc.tls, tc.anonymous)
			cfg := string(HAProxyConfigSecret(vk, "spw").Data["haproxy.cfg"])
			if dir := os.Getenv("HAPROXY_DUMP_DIR"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, "haproxy-"+tc.name+".cfg"), []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for i := range 3 {
				host := ServerHost(vk, i)
				for _, want := range []string{
					"  server S" + string(rune('0'+i)) + " " + host + ":6379\n",
					"  use-server S" + string(rune('0'+i)) + " if { srv_is_up(S" + string(rune('0'+i)) + ") } { nbsrv(named_" + string(rune('0'+i)) + ") ge 2 }\n",
					"backend named_" + string(rune('0'+i)) + "\n",
					"  tcp-check expect string " + host + "\n",
					"  server N" + string(rune('0'+i)) + " " + SentinelHost(vk, i) + ":26379\n",
				} {
					if !strings.Contains(cfg, want) {
						t.Errorf("haproxy.cfg lacks %q", want)
					}
				}
			}
			for _, want := range []string{"tcp-check expect string role:master", "on-marked-down shutdown-sessions", "monitor fail if no_primary"} {
				if !strings.Contains(cfg, want) {
					t.Errorf("haproxy.cfg lacks %q", want)
				}
			}
			if got := strings.Contains(cfg, `AUTH _sentinel spw\r\n`); got == tc.anonymous {
				t.Errorf("AUTH in the checks: %v, want %v", got, !tc.anonymous)
			}
			if got := strings.Contains(cfg, "check-ssl verify required"); got != tc.tls {
				t.Errorf("TLS checks: %v, want %v", got, tc.tls)
			}
			// TLS passes through: HAProxy never terminates it.
			if strings.Contains(cfg, " ssl ") || strings.Contains(cfg, " crt ") {
				t.Error("haproxy.cfg terminates TLS")
			}
		})
	}
}

func TestSentinelWorkloads(t *testing.T) {
	vk := sentinelValkey(true, false)
	cfg := &globalcfg.Config{ValkeyImage: "valkey:test"}

	sts := SentinelStatefulSet(vk, cfg, "h1")
	if sts.Name != "vk-sentinel" || ptr.Deref(sts.Spec.Replicas, 0) != 3 || sts.Spec.ServiceName != "vk-sentinel-headless" {
		t.Errorf("sentinel StatefulSet %s: replicas %d, service %s", sts.Name, ptr.Deref(sts.Spec.Replicas, 0), sts.Spec.ServiceName)
	}
	if sts.Spec.Selector.MatchLabels["app.kubernetes.io/component"] != ValkeySentinel {
		t.Errorf("sentinel selector = %v", sts.Spec.Selector.MatchLabels)
	}
	c := sts.Spec.Template.Spec.Containers[0]
	if c.Image != "valkey:test" || sts.Spec.Template.Annotations[SentinelConfigHashAnnotation] != "h1" {
		t.Errorf("sentinel image %q, hash %q", c.Image, sts.Spec.Template.Annotations[SentinelConfigHashAnnotation])
	}
	if !hasEnv(c.Env, "SENTINEL_ID_SALT", "uid-1") || !hasEnv(c.Env, "VALKEY_TLS_ENABLED", "yes") {
		t.Errorf("sentinel env = %v", c.Env)
	}
	if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == tlsVolumeName }) {
		t.Error("sentinel lacks the TLS volume")
	}

	deploy := HAProxyDeployment(vk, "h2")
	if deploy.Name != "vk-haproxy" || ptr.Deref(deploy.Spec.Replicas, 0) != 2 {
		t.Errorf("HAProxy Deployment %s: replicas %d", deploy.Name, ptr.Deref(deploy.Spec.Replicas, 0))
	}
	if deploy.Spec.Template.Spec.Containers[0].Image != DefaultHAProxyImage {
		t.Errorf("HAProxy image %q", deploy.Spec.Template.Spec.Containers[0].Image)
	}

	// The client Service reaches HAProxy, which reaches the primary.
	svc := ClientService(vk)
	if svc.Spec.Selector["app.kubernetes.io/component"] != ValkeyHAProxy {
		t.Errorf("client Service selects %v", svc.Spec.Selector)
	}
	if svc := ClientService(&hyperv1.Valkey{ObjectMeta: vk.ObjectMeta}); svc.Spec.Selector["app.kubernetes.io/component"] != Valkey {
		t.Errorf("without sentinel, the client Service selects %v", svc.Spec.Selector)
	}

	cert := Certificate(vk)
	for _, name := range []string{"vk-sentinel.ns.svc", "*.vk-sentinel-headless.ns.svc.cluster.local"} {
		if !slices.Contains(cert.Spec.DNSNames, name) {
			t.Errorf("certificate lacks %s", name)
		}
	}
}

func TestSentinelServers(t *testing.T) {
	vk := sentinelValkey(false, false)
	sts := StatefulSet(vk, StatefulSetOptions{Config: &globalcfg.Config{ValkeyImage: "valkey:test"}})
	c := sts.Spec.Template.Spec.Containers[0]
	if ptr.Deref(sts.Spec.Replicas, 0) != 3 {
		t.Errorf("servers = %d, want 3", ptr.Deref(sts.Spec.Replicas, 0))
	}
	if len(c.Command) < 5 || c.Command[0] != "sh" || c.Command[2] != replicationWrapper || c.Command[4] != "valkey-server" {
		t.Errorf("command = %q", c.Command)
	}
	cmd := strings.Join(c.Command, " ")
	if !strings.Contains(cmd, "--replica-announce-ip $(POD_NAME).vk-headless.ns.svc.cluster.local") {
		t.Errorf("command does not announce the pod's name: %q", cmd)
	}
	if strings.Contains(cmd, "cluster-announce") || strings.Contains(cmd, StartScriptPath) {
		t.Errorf("command has cluster options: %q", cmd)
	}
	if !hasEnv(c.Env, "VALKEY_SENTINEL", "yes") || !hasEnv(c.Env, "VALKEY_SENTINEL_USER", SentinelUser) {
		t.Errorf("server env = %v", c.Env)
	}

	cm, err := ConfigMap(vk, PersistenceConf{Save: `""`, AppendOnly: "no", AppendFsync: "everysec"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range append([]string{SentinelEnvKey}, sentinelScripts...) {
		if cm.Data[key] == "" {
			t.Errorf("ConfigMap lacks %s", key)
		}
	}
	if !strings.Contains(cm.Data["valkey.conf"], "cluster-enabled no") {
		t.Error("valkey.conf enables the cluster")
	}
	// Other Valkeys' ConfigMaps don't change.
	plain, err := ConfigMap(&hyperv1.Valkey{ObjectMeta: vk.ObjectMeta}, PersistenceConf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := plain.Data[SentinelEnvKey]; ok {
		t.Error("a Valkey without sentinel has sentinel.env")
	}
}

func TestSentinelUser(t *testing.T) {
	p := InternalPasswords{Operator: "o", Replication: "r", Exporter: "e"}
	if slices.ContainsFunc(p.Users(), func(u InternalUser) bool { return u.Name == SentinelUser }) {
		t.Error("a Valkey without sentinel has _sentinel")
	}
	p.Sentinel = "s"
	if !slices.ContainsFunc(p.Users(), func(u InternalUser) bool { return u.Name == SentinelUser }) {
		t.Error("_sentinel is missing")
	}
	file, _ := RenderACLFile([]string{"pw"}, p, nil)
	if !strings.Contains(file, "user _sentinel on "+PasswordHash("s")+" -@all &* +multi") {
		t.Errorf("users.acl:\n%s", file)
	}
	sec := AuthConfSecret(&hyperv1.Valkey{}, "pw", "", "", p, ACL{})
	if string(sec.Data[AuthConfSentinelKey]) != "s" {
		t.Error("auth.conf Secret lacks the sentinel password")
	}
}

func hasEnv(env []corev1.EnvVar, name, value string) bool {
	return slices.ContainsFunc(env, func(e corev1.EnvVar) bool { return e.Name == name && e.Value == value })
}
