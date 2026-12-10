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
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	hyperspikeiov1 "hyperspike.io/valkey-operator/api/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestLabels(t *testing.T) {
	testLabels := map[string]string{
		"app": "valkey",
	}
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
			Labels:    testLabels,
		},
	}
	result := labels(valkey)
	if testLabels["app"] != result["app"] {
		t.Errorf("Expected %v, got %v", testLabels["app"], result["app"])
	}
	if result["app.kubernetes.io/name"] != "valkey" {
		t.Errorf("Expected %v, got %v", "valkey", result["app.kubernetes.io/name"])
	}
	if result["app.kubernetes.io/instance"] != "test-resource" {
		t.Errorf("Expected %v, got %v", "test-resource", result["app.kubernetes.io/instance"])
	}
	result["app.kubernetes.io/component"] = Metrics
	result2 := labels(valkey)
	if result["app.kubernetes.io/component"] != "metrics" {
		t.Errorf("Expected %v, got %v", "metrics", result["app.kubernetes.io/component"])
	}
	if result2["app.kubernetes.io/component"] != "valkey" {
		t.Errorf("Expected %v, got %v", "valkey", result["app.kubernetes.io/component"])
	}
}

func TestLabelsNilMap(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
			// Labels intentionally nil
		},
	}
	result := labels(valkey)
	if result == nil {
		t.Fatal("Expected non-nil map, got nil")
	}
	if result["app.kubernetes.io/name"] != "valkey" {
		t.Errorf("Expected %v, got %v", "valkey", result["app.kubernetes.io/name"])
	}
	if result["app.kubernetes.io/instance"] != "test-resource" {
		t.Errorf("Expected %v, got %v", "test-resource", result["app.kubernetes.io/instance"])
	}
}

func TestLabelsApplySetFiltering(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
			Labels: map[string]string{
				"app":                            "valkey",
				"team":                           "platform",
				"applyset.kubernetes.io/part-of": "applyset-abc123",
				"applyset.kubernetes.io/id":      "some-id",
				"applyset.kubernetes.io/tooling": "kro/v0.8.5",
			},
		},
	}
	result := labels(valkey)

	// User labels should be propagated
	if result["app"] != "valkey" {
		t.Errorf("Expected user label 'app' to be propagated, got %v", result["app"])
	}
	if result["team"] != "platform" {
		t.Errorf("Expected user label 'team' to be propagated, got %v", result["team"])
	}

	// ApplySet labels should NOT be propagated
	if _, ok := result["applyset.kubernetes.io/part-of"]; ok {
		t.Error("applyset.kubernetes.io/part-of should not be propagated to child resources")
	}
	if _, ok := result["applyset.kubernetes.io/id"]; ok {
		t.Error("applyset.kubernetes.io/id should not be propagated to child resources")
	}
	if _, ok := result["applyset.kubernetes.io/tooling"]; ok {
		t.Error("applyset.kubernetes.io/tooling should not be propagated to child resources")
	}

	// Standard labels should still be set
	if result["app.kubernetes.io/name"] != "valkey" {
		t.Errorf("Expected %v, got %v", "valkey", result["app.kubernetes.io/name"])
	}
}

func TestAnnotationsApplySetFiltering(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
			Annotations: map[string]string{
				"user-annotation": "keep-me",
				"applyset.kubernetes.io/contains-group-kinds":  "Service,Deployment.apps",
				"applyset.kubernetes.io/additional-namespaces": "flux-system",
				"applyset.kubernetes.io/tooling":               "kro/v0.8.5",
			},
		},
	}
	result := annotations(valkey)

	// User annotations should be propagated
	if result["user-annotation"] != "keep-me" {
		t.Errorf("Expected user annotation to be propagated, got %v", result["user-annotation"])
	}

	// ApplySet annotations should NOT be propagated
	if _, ok := result["applyset.kubernetes.io/contains-group-kinds"]; ok {
		t.Error("applyset.kubernetes.io/contains-group-kinds should not be propagated to child resources")
	}
	if _, ok := result["applyset.kubernetes.io/additional-namespaces"]; ok {
		t.Error("applyset.kubernetes.io/additional-namespaces should not be propagated to child resources")
	}
}

func TestAnnotationsOnlyApplySet(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
			Annotations: map[string]string{
				"applyset.kubernetes.io/contains-group-kinds": "Service",
				"applyset.kubernetes.io/tooling":              "kro/v0.8.5",
			},
		},
	}
	result := annotations(valkey)
	if result != nil {
		t.Errorf("Expected nil when all annotations are filtered, got %v", result)
	}
}

func TestAnnotationsNil(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
		},
	}
	result := annotations(valkey)
	if result != nil {
		t.Errorf("Expected nil for empty annotations, got %v", result)
	}
}

func TestAnnotations(t *testing.T) {
	testAnnotations := map[string]string{
		"app": "valkey",
	}
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "test-resource",
			Namespace:   "default",
			Annotations: testAnnotations,
		},
	}
	result := annotations(valkey)
	if testAnnotations["app"] != result["app"] {
		t.Errorf("Expected %v, got %v", testAnnotations["app"], result["app"])
	}
}

func TestServicePasswordKey(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
		},
	}
	result := getServicePasswordKey(valkey)
	if result != "password" {
		t.Errorf("Expected %v, got %v", "test-resource", result)
	}
	valkey.Spec.ServicePassword = &corev1.SecretKeySelector{
		Key: "test-password",
	}
	result = getServicePasswordKey(valkey)
	if result != "test-password" {
		t.Errorf("Expected %v, got %v", "test-password", result)
	}
}

func TestResolveEndpointType(t *testing.T) {
	tests := []struct {
		name     string
		spec     hyperspikeiov1.ValkeySpec
		expected string
	}{
		{
			name:     "defaults to ip when nothing is set",
			spec:     hyperspikeiov1.ValkeySpec{},
			expected: "ip",
		},
		{
			name:     "respects ClusterPreferredEndpointType=hostname",
			spec:     hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"},
			expected: "hostname",
		},
		{
			name:     "respects ClusterPreferredEndpointType=ip explicitly",
			spec:     hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "ip"},
			expected: "ip",
		},
		{
			name:     "TLS overrides ClusterPreferredEndpointType to hostname",
			spec:     hyperspikeiov1.ValkeySpec{TLS: true, ClusterPreferredEndpointType: "ip"},
			expected: "hostname",
		},
		{
			name:     "TLS implies hostname even when ClusterPreferredEndpointType is unset",
			spec:     hyperspikeiov1.ValkeySpec{TLS: true},
			expected: "hostname",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			valkey := &hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
				Spec:       tt.spec,
			}
			result := resolveEndpointType(valkey)
			if result != tt.expected {
				t.Errorf("resolveEndpointType() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestServicePasswordName(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-resource",
			Namespace: "default",
		},
	}
	result := getServicePasswordName(valkey)
	if result != "test-resource" {
		t.Errorf("Expected %v, got %v", "test-resource", result)
	}
	valkey.Spec.ServicePassword = &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{
			Name: "test-password",
		},
	}
	result = getServicePasswordName(valkey)
	if result != "test-password" {
		t.Errorf("Expected %v, got %v", "test-password", result)
	}
}

func TestRenderValkeyConfModulesAndExtraConfig(t *testing.T) {
	valkey := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "default"},
		Spec: hyperspikeiov1.ValkeySpec{
			Modules: []hyperspikeiov1.ModuleConfig{
				{Path: "/usr/lib/valkey/libsearch.so", Args: []string{"--use-coordinator"}},
				{Path: "/usr/lib/valkey/libjson.so"},
			},
			ExtraConfig: "maxmemory 2gb\nmaxmemory-policy allkeys-lru",
		},
	}
	conf, err := renderValkeyConf(valkey)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nloadmodule /usr/lib/valkey/libsearch.so --use-coordinator\n",
		"\nloadmodule /usr/lib/valkey/libjson.so\n",
		"\nmaxmemory 2gb\nmaxmemory-policy allkeys-lru\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("rendered valkey.conf is missing %q", want)
		}
	}
	// extraConfig must come last so its directives win over the defaults.
	if strings.LastIndex(conf, "maxmemory-policy") < strings.LastIndex(conf, "cluster-preferred-endpoint-type") {
		t.Error("extraConfig is not rendered after the operator's own directives")
	}

	plain, err := renderValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "\nloadmodule ") {
		t.Error("loadmodule rendered without any modules")
	}
}

func TestPodAnnotationsUserConfigHash(t *testing.T) {
	base := &hyperspikeiov1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Annotations: map[string]string{"keep": "me"}},
	}
	if _, ok := podAnnotations(base)[userConfigHashAnnotation]; ok {
		t.Error("config hash set without modules or extraConfig")
	}

	withExtra := base.DeepCopy()
	withExtra.Spec.ExtraConfig = "maxmemory 1gb"
	a := podAnnotations(withExtra)
	if a["keep"] != "me" {
		t.Error("CR annotation dropped from pod annotations")
	}
	h1 := a[userConfigHashAnnotation]
	if h1 == "" {
		t.Fatal("config hash not set with extraConfig")
	}
	if base.Annotations[userConfigHashAnnotation] != "" {
		t.Error("podAnnotations modified the CR's annotations")
	}

	changed := withExtra.DeepCopy()
	changed.Spec.ExtraConfig = "maxmemory 2gb"
	if podAnnotations(changed)[userConfigHashAnnotation] == h1 {
		t.Error("config hash did not change with extraConfig")
	}

	withModule := base.DeepCopy()
	withModule.Spec.Modules = []hyperspikeiov1.ModuleConfig{{Path: "/m.so"}}
	if podAnnotations(withModule)[userConfigHashAnnotation] == "" {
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
			cmd := valkeyCommand(&hyperspikeiov1.Valkey{
				ObjectMeta: metav1.ObjectMeta{Name: "cache", Namespace: "apps"},
				Spec:       tt.spec,
			})
			if got := slices.Contains(cmd, authConfPath); got != tt.auth {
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
	auth := valkeyCommand(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{}})
	if want := []string{"valkey-server", valkeyConfPath, "--include", authConfPath}; !slices.Equal(auth, want) {
		t.Errorf("auth command = %v, want %v", auth, want)
	}
	anon := valkeyCommand(&hyperspikeiov1.Valkey{Spec: hyperspikeiov1.ValkeySpec{AnonymousAuth: true}})
	if want := []string{"valkey-server", valkeyConfPath, "--protected-mode", "no"}; !slices.Equal(anon, want) {
		t.Errorf("anonymous command = %v, want %v", anon, want)
	}
}

// Renewed certificates are only picked up without a restart when Valkey is
// told to watch them.
func TestRenderValkeyConfTLSAutoReload(t *testing.T) {
	for _, tls := range []bool{false, true} {
		conf, err := renderValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}, Spec: hyperspikeiov1.ValkeySpec{TLS: tls}})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(conf, "\ntls-auto-reload-interval 60\n"); got != tls {
			t.Errorf("tls=%v: tls-auto-reload-interval present=%v", tls, got)
		}
	}
}

func TestRenderValkeyConfEndpointType(t *testing.T) {
	tests := []struct {
		spec hyperspikeiov1.ValkeySpec
		want string
	}{
		{hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "ip"}, "ip"},
		{hyperspikeiov1.ValkeySpec{ClusterPreferredEndpointType: "hostname"}, "hostname"},
		{hyperspikeiov1.ValkeySpec{TLS: true, ClusterPreferredEndpointType: "ip"}, "hostname"},
	}
	for _, tt := range tests {
		conf, err := renderValkeyConf(&hyperspikeiov1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "test"}, Spec: tt.spec})
		if err != nil {
			t.Fatal(err)
		}
		if line := "\ncluster-preferred-endpoint-type " + tt.want + "\n"; !strings.Contains(conf, line) {
			t.Errorf("spec %+v: conf missing %q", tt.spec, strings.TrimSpace(line))
		}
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

func TestSchedulingChanged(t *testing.T) {
	base := corev1.PodSpec{}
	for _, tc := range []struct {
		name    string
		desired corev1.PodSpec
		want    bool
	}{
		{"unchanged", corev1.PodSpec{}, false},
		{"empty node selector", corev1.PodSpec{NodeSelector: map[string]string{}}, false},
		{"node selector", corev1.PodSpec{NodeSelector: map[string]string{"pool": "db"}}, true},
		{"tolerations", corev1.PodSpec{Tolerations: []corev1.Toleration{{Key: "db", Operator: corev1.TolerationOpExists}}}, true},
		{"topology spread", corev1.PodSpec{TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{MaxSkew: 1}}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := schedulingChanged(&base, &tc.desired); got != tc.want {
				t.Fatalf("schedulingChanged = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHostZonesCaches(t *testing.T) {
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	gets := 0
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "h1", Labels: map[string]string{corev1.LabelTopologyZone: "z1"}},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			gets++
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	r := &ValkeyReconciler{Client: c, Scheme: s}
	nodes := map[string]*valkeyNode{
		"a": {host: "h1"}, "b": {host: "h1"}, "c": {host: "h2"}, "d": {},
	}
	for range 3 {
		if diff := cmp.Diff(map[string]string{"h1": "z1", "h2": ""}, r.hostZones(context.Background(), nodes)); diff != "" {
			t.Fatalf("zones (-want +got):\n%s", diff)
		}
	}
	if gets != 2 {
		t.Fatalf("want 2 node reads (one per host, missing one cached too), got %d", gets)
	}
}
