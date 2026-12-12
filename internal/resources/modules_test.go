package resources

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestModulePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		i    int
		m    hyperv1.ModuleConfig
		want string
	}{
		{"image, relative path", 2, hyperv1.ModuleConfig{Path: "lib/bloom.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/2/lib/bloom.so"},
		{"image, absolute path", 0, hyperv1.ModuleConfig{Path: "/bloom.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/0/bloom.so"},
		{"image, path escaping the mount", 1, hyperv1.ModuleConfig{Path: "lib/../../../etc/x.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/1/etc/x.so"},
	} {
		got, err := modulePath(tc.i, tc.m)
		if err != nil || got != tc.want {
			t.Errorf("%s: modulePath = %q, %v, want %q", tc.name, got, err, tc.want)
		}
	}
	for _, p := range []string{"/", ".", "..", "a/..", "./", "a/b/../.."} {
		m := hyperv1.ModuleConfig{Path: p, Image: &hyperv1.ModuleImage{Reference: "x"}}
		if got, err := modulePath(0, m); err == nil {
			t.Errorf("modulePath(%q) = %q, want an error: it names the image root", p, got)
		}
	}
}

func TestModulePullPolicy(t *testing.T) {
	for ref, want := range map[string]corev1.PullPolicy{
		"example.com/bloom:1":           corev1.PullIfNotPresent,
		"example.com:5000/bloom:1":      corev1.PullIfNotPresent,
		"example.com/bloom:latest":      corev1.PullAlways,
		"example.com/bloom":             corev1.PullAlways,
		"example.com:5000/bloom":        corev1.PullAlways,
		"example.com/bloom@sha256:abcd": corev1.PullIfNotPresent,
		// The server decides by the tag alone, so :latest pulls even
		// when a digest pins it.
		"example.com/bloom:latest@sha256:abcd":      corev1.PullAlways,
		"example.com/bloom:1@sha256:abcd":           corev1.PullIfNotPresent,
		"example.com:5000/bloom@sha256:abcd":        corev1.PullIfNotPresent,
		"example.com:5000/bloom:latest@sha256:abcd": corev1.PullAlways,
	} {
		if got := modulePullPolicy(&hyperv1.ModuleImage{Reference: ref}); got != want {
			t.Errorf("modulePullPolicy(%q) = %s, want %s", ref, got, want)
		}
	}
	if got := modulePullPolicy(&hyperv1.ModuleImage{Reference: "x:1", PullPolicy: corev1.PullNever}); got != corev1.PullNever {
		t.Errorf("an explicit pull policy was replaced with %s", got)
	}
}

func TestModuleVolumesDropped(t *testing.T) {
	valkey := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "/usr/lib/valkey/libjson.so"},
		{Path: "bloom.so", Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
	}}}
	sent := &corev1.PodSpec{Containers: []corev1.Container{{Name: Valkey}}}
	addModuleVolumes(sent, valkey)
	if ModuleVolumesDropped(valkey, sent) {
		t.Error("reported the volumes the operator builds as dropped")
	}
	// What a server without image volumes stores: neither volume nor mount.
	if !ModuleVolumesDropped(valkey, &corev1.PodSpec{Containers: []corev1.Container{{Name: Valkey}}}) {
		t.Error("missed the dropped module volume")
	}
	if ModuleVolumesDropped(&hyperv1.Valkey{}, &corev1.PodSpec{}) {
		t.Error("reported dropped volumes for a Valkey without module images")
	}
}

func TestRenderValkeyConfModuleImage(t *testing.T) {
	valkey := &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
			{Path: "/usr/lib/valkey/libjson.so"},
			{Path: "bloom.so", Args: []string{"BF_CAPACITY", "100"}, Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
		}},
	}
	conf, err := ValkeyConf(valkey, PersistenceConf{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, "\nloadmodule /usr/lib/valkey/libjson.so\n") {
		t.Error("valkey.conf does not load the module without an image")
	}
	// The ConfigMap is shared by pods made from older templates, which
	// don't mount the image: the module is loaded from the command line.
	if strings.Contains(conf, "bloom") {
		t.Errorf("valkey.conf loads the module with an image:\n%s", conf)
	}

	valkey.Spec.Modules[1].Path = "lib/.."
	if _, err := ValkeyConf(valkey, PersistenceConf{}); err == nil {
		t.Error("rendered valkey.conf for a module path naming the image root")
	}
}

func TestCommandModuleImage(t *testing.T) {
	valkey := &hyperv1.Valkey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "ns"},
		Spec: hyperv1.ValkeySpec{AnonymousAuth: true, Modules: []hyperv1.ModuleConfig{
			{Path: "/usr/lib/valkey/libjson.so"},
			{Path: "bloom.so", Args: []string{"BF_CAPACITY", "100"}, Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
			{Path: "/lib/x.so", Args: []string{"$(HOME)", "it's"}, Image: &hyperv1.ModuleImage{Reference: "example.com/x:1"}},
		}},
	}
	want := []string{
		"--loadmodule /valkey/modules/1/bloom.so BF_CAPACITY 100",
		"--loadmodule /valkey/modules/2/lib/x.so $$(HOME) it's",
	}
	cmd := Command(valkey, nil)
	if got := cmd[len(cmd)-2:]; !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("command ends with %q, want %q", got, want)
	}
	if slices.ContainsFunc(cmd, func(s string) bool { return strings.Contains(s, "libjson") }) {
		t.Error("the module without an image is on the command line too")
	}
	cmd = Command(valkey, &Global{LocalDomain: "m1.example"})
	if got := cmd[len(cmd)-2:]; !equality.Semantic.DeepEqual(got, want) {
		t.Errorf("global member's command ends with %q, want %q", got, want)
	}

	// A member on network LoadBalancer runs a shell script: the options must
	// reach valkey-server as the same arguments. Run the script with the
	// kubelet's $$ expansion applied, printing the arguments instead.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	cmd = Command(valkey, &Global{LocalDomain: "m1.example", LoadBalancer: true})
	script := strings.ReplaceAll(cmd[2], "$$", "$")
	script = strings.Replace(script, "exec valkey-server", `printf '%s\n'`, 1)
	out, err := exec.Command("sh", "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	wantLB := []string{
		"--loadmodule /valkey/modules/1/bloom.so BF_CAPACITY 100",
		"--loadmodule /valkey/modules/2/lib/x.so $(HOME) it's",
	}
	if got := args[len(args)-2:]; !equality.Semantic.DeepEqual(got, wantLB) {
		t.Errorf("LoadBalancer member runs valkey-server with %q, want it to end with %q", args, wantLB)
	}
}

func TestAddModuleVolumes(t *testing.T) {
	spec := &corev1.PodSpec{Containers: []corev1.Container{{Name: Valkey}, {Name: "metrics"}}}
	addModuleVolumes(spec, &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "/usr/lib/valkey/libjson.so"},
		{Path: "bloom.so", Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1", PullPolicy: corev1.PullAlways}},
	}}})
	if len(spec.Volumes) != 1 {
		t.Fatalf("got %d volumes, want 1 (only the module with an image)", len(spec.Volumes))
	}
	v := spec.Volumes[0]
	if v.Name != "module-1" || v.Image == nil || v.Image.Reference != "example.com/bloom:1" || v.Image.PullPolicy != corev1.PullAlways {
		t.Errorf("unexpected volume %+v", v)
	}
	defaulted := &corev1.PodSpec{Containers: []corev1.Container{{Name: Valkey}}}
	addModuleVolumes(defaulted, &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "bloom.so", Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
	}}})
	if got := defaulted.Volumes[0].Image.PullPolicy; got != corev1.PullIfNotPresent {
		t.Errorf("unset pull policy rendered as %q, want the server default IfNotPresent", got)
	}
	want := corev1.VolumeMount{Name: "module-1", MountPath: "/valkey/modules/1", ReadOnly: true}
	if m := spec.Containers[0].VolumeMounts; len(m) != 1 || !equality.Semantic.DeepEqual(m[0], want) {
		t.Errorf("valkey container mounts = %+v, want [%+v]", m, want)
	}
	if len(spec.Containers[1].VolumeMounts) != 0 {
		t.Error("module mounted into a container other than valkey")
	}
}

func TestPodAnnotationsModuleImage(t *testing.T) {
	plain := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{{Path: "/m.so"}}}}
	// Guards the hash of existing clusters: modules without an image must
	// hash as they did before images were supported, or upgrading the
	// operator would roll their pods.
	const pinned = "886065fb38cd79fd"
	if got := podAnnotations(plain)[UserConfigHashAnnotation]; got != pinned {
		t.Errorf("hash for a module without an image is %s, want the pre-image %s", got, pinned)
	}

	// Modules with an image are in the pod template itself (volume and
	// command line), so they stay out of the hash of valkey.conf.
	mixed := plain.DeepCopy()
	mixed.Spec.Modules = append(mixed.Spec.Modules,
		hyperv1.ModuleConfig{Path: "b.so", Image: &hyperv1.ModuleImage{Reference: "example.com/b:1"}})
	if got := podAnnotations(mixed)[UserConfigHashAnnotation]; got != pinned {
		t.Errorf("a module with an image changed the hash of valkey.conf to %s", got)
	}
	onlyImage := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: mixed.Spec.Modules[1:]}}
	if got, ok := podAnnotations(onlyImage)[UserConfigHashAnnotation]; ok {
		t.Errorf("valkey.conf loads no module, yet the template has a config hash %s", got)
	}
}
