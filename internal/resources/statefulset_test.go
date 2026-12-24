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

package resources

import (
	"slices"
	"strings"
	"testing"

	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPodAnnotationsUserConfigHash(t *testing.T) {
	base := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Annotations: map[string]string{"keep": "me"}},
	}
	if _, ok := podAnnotations(base)[UserConfigHashAnnotation]; ok {
		t.Error("config hash set without modules or extraConfig")
	}

	withExtra := base.DeepCopy()
	withExtra.Spec.ExtraConfig = "maxmemory 1gb"
	a := podAnnotations(withExtra)
	if a["keep"] != "me" {
		t.Error("CR annotation dropped from pod annotations")
	}
	h1 := a[UserConfigHashAnnotation]
	if h1 == "" {
		t.Fatal("config hash not set with extraConfig")
	}
	if base.Annotations[UserConfigHashAnnotation] != "" {
		t.Error("podAnnotations modified the CR's annotations")
	}

	changed := withExtra.DeepCopy()
	changed.Spec.ExtraConfig = "maxmemory 2gb"
	if podAnnotations(changed)[UserConfigHashAnnotation] == h1 {
		t.Error("config hash did not change with extraConfig")
	}

	// The shape leaves the values of live directives out.
	if UserConfigShape(base) != NoUserConfigShape {
		t.Error("a Valkey without modules or extraConfig has a shape of its own")
	}
	shape := UserConfigShape(withExtra)
	if UserConfigShape(changed) != shape {
		t.Error("shape changed with the value of a live directive")
	}
	for _, extra := range []string{
		"maxmemory 1gb\nio-threads 4", // a directive that needs a restart
		"maxmemory 1gb\ntimeout 30",   // a new live directive
		"",                            // a live directive removed
	} {
		other := withExtra.DeepCopy()
		other.Spec.ExtraConfig = extra
		if UserConfigShape(other) == shape {
			t.Errorf("shape did not change with extraConfig %q", extra)
		}
	}

	withModule := base.DeepCopy()
	withModule.Spec.Modules = []hyperspikeiov1.ModuleConfig{{Path: "/m.so"}}
	if podAnnotations(withModule)[UserConfigHashAnnotation] == "" {
		t.Error("config hash not set with modules")
	}
}

func TestValkeyCommandAnnounceHostname(t *testing.T) {
	const want = "$(POD_NAME).cache-headless.apps.svc.cluster.local"
	tests := []struct {
		name     string
		spec     hyperspikeiov1.ValkeySpec
		announce bool
		auth     bool
	}{
		{name: "ip with auth", spec: hyperspikeiov1.ValkeySpec{}, auth: true},
		{name: "ip anonymous", spec: hyperspikeiov1.ValkeySpec{AnonymousAuth: true}},
		{name: "hostname with auth", spec: hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}, announce: true, auth: true},
		{name: "hostname anonymous", spec: hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname", AnonymousAuth: true}, announce: true},
		{name: "TLS implies hostname", spec: hyperspikeiov1.ValkeySpec{TLS: true, ClusterPreferredEndpointType: "ip"}, announce: true, auth: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.spec.ClusterDomain = "cluster.local"
			cmd := Command(&hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
				Spec:       tt.spec,
			}, nil)
			if got := slices.Contains(cmd, AuthConfPath); got != tt.auth {
				t.Errorf("auth.conf included = %v, want %v: %v", got, tt.auth, cmd)
			}
			if strings.Contains(strings.Join(cmd, " "), "PASSWORD") {
				t.Errorf("password on the command line: %v", cmd)
			}
			i := slices.Index(cmd, "--cluster-announce-hostname")
			if !tt.announce {
				if i >= 0 {
					t.Errorf("announce hostname set with ip endpoints: %v", cmd)
				}
				return
			}
			if i < 0 || i+1 >= len(cmd) {
				t.Fatalf("announce hostname missing from %v", cmd)
			}
			if cmd[i+1] != want {
				t.Errorf("announce hostname = %q, want %q", cmd[i+1], want)
			}
		})
	}
}

// The password never appears on the command line, which every process on the
// node can read: valkey-server includes it from auth.conf.
func TestValkeyCommandIP(t *testing.T) {
	auth := Command(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{}}, nil)
	if want := []string{"sh", "-c", startWrapper, StartScript, "valkey-server", ValkeyConfPath, "--include", AuthConfPath,
		"--cluster-announce-ip", "$(POD_IP)", "--replica-announce-ip", "$(POD_IP)"}; !slices.Equal(auth, want) {
		t.Errorf("auth command = %v, want %v", auth, want)
	}
	anon := Command(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{AnonymousAuth: true}}, nil)
	if want := []string{"sh", "-c", startWrapper, StartScript, "valkey-server", ValkeyConfPath, "--protected-mode", "no",
		"--cluster-announce-ip", "$(POD_IP)", "--replica-announce-ip", "$(POD_IP)"}; !slices.Equal(anon, want) {
		t.Errorf("anonymous command = %v, want %v", anon, want)
	}
	// A standalone server has no replica to hand over to.
	alone := Command(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{Standalone: true}}, nil)
	if alone[0] != "valkey-server" {
		t.Errorf("standalone command = %v", alone)
	}
	// The LoadBalancer member's shell execs valkey-server through start.sh.
	lb := Command(&hyperspikeiov1.Valkey{}, &Global{LocalDomain: "a.example", LoadBalancer: true})
	if !strings.Contains(lb[len(lb)-1], execStartServer) {
		t.Errorf("LoadBalancer command = %v", lb)
	}
	// Both forms undo to the command from before start.sh.
	if got := WithoutStartScript(auth); !slices.Equal(got, LegacyCommand(&hyperspikeiov1.Valkey{}, nil)) {
		t.Errorf("WithoutStartScript(%v) = %v", auth, got)
	}
	legacyLB := LegacyCommand(&hyperspikeiov1.Valkey{}, &Global{LocalDomain: "a.example", LoadBalancer: true})
	if got := WithoutStartScript(lb); !slices.Equal(got, legacyLB) {
		t.Errorf("WithoutStartScript(%v) = %v, want %v", lb, got, legacyLB)
	}
}

func TestProxySecurityContextPlatformManaged(t *testing.T) {
	sc := proxySecurityContext(&hyperspikeiov1.Valkey{})
	if sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.RunAsUser == nil || *sc.RunAsUser != envoyUID {
		t.Errorf("default proxy context should run as non-root uid %d: %+v", envoyUID, sc)
	}
	sc = proxySecurityContext(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{PlatformManagedSecurityContext: true}})
	if sc.RunAsNonRoot != nil || sc.RunAsUser != nil || sc.RunAsGroup != nil {
		t.Errorf("platform-managed proxy context should leave the user to the platform: %+v", sc)
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.SeccompProfile == nil {
		t.Errorf("platform-managed proxy context lost its hardening: %+v", sc)
	}
}

func TestValkeyCommandStandaloneNoAnnounce(t *testing.T) {
	cmd := Command(&hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
		Spec:       hyperspikeiov1.ValkeySpec{Standalone: true, TLS: true, ClusterDomain: "cluster.local"},
	}, nil)
	if slices.Contains(cmd, "--cluster-announce-hostname") {
		t.Errorf("standalone command announces a cluster hostname: %v", cmd)
	}
}

func TestPreStopFailoverWait(t *testing.T) {
	grace := func(s int64) *hyperspikeiov1.Valkey {
		return &hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{TerminationGracePeriodSeconds: &s}}
	}
	if got := terminationGracePeriod(&hyperspikeiov1.Valkey{}); got != 60 {
		t.Fatalf("default grace = %d, want 60", got)
	}
	for _, c := range []struct{ grace, want int64 }{{60, 30}, {120, 30}, {20, 10}, {1, 1}} {
		if got := preStopFailoverWait(grace(c.grace)); got != c.want {
			t.Fatalf("grace %d: wait = %d, want %d", c.grace, got, c.want)
		}
	}
}

// VALKEY_NODES tells the probes whether the pod is a single node.
func TestNodeNames(t *testing.T) {
	v := &hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"},
		Spec: hyperspikeiov1.ValkeySpec{Standalone: true, Shards: 5}}
	if got := getNodeNames(v); got != "vk-0.vk-headless" {
		t.Errorf("standalone VALKEY_NODES = %q, want one node", got)
	}
	v.Spec.Replicas = 1
	if got := getNodeNames(v); got != "vk-0.vk-headless vk-1.vk-headless" {
		t.Errorf("standalone with a replica: VALKEY_NODES = %q, want two nodes", got)
	}
	v.Spec.Standalone = false
	if got := strings.Fields(getNodeNames(v)); len(got) != 10 {
		t.Errorf("cluster VALKEY_NODES = %q, want 10 nodes", got)
	}
}

// Server-side apply refuses a list that repeats a key.
func TestImagePullSecretsOnce(t *testing.T) {
	v := &hyperspikeiov1.Valkey{}
	if got := imagePullSecrets(v); got != nil {
		t.Errorf("none = %v, want nil", got)
	}
	a, b := corev1.LocalObjectReference{Name: "a"}, corev1.LocalObjectReference{Name: "b"}
	v.Spec.ImagePullSecrets = []corev1.LocalObjectReference{b, a, b}
	if got := imagePullSecrets(v); !slices.Equal(got, []corev1.LocalObjectReference{b, a}) {
		t.Errorf("got %v, want each once, in order", got)
	}
}
