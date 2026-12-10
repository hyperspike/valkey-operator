package resources

import (
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestModulePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		i    int
		m    hyperv1.ModuleConfig
		want string
	}{
		{"no image", 0, hyperv1.ModuleConfig{Path: "/usr/lib/valkey/libjson.so"}, "/usr/lib/valkey/libjson.so"},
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

func TestModuleImageVolumeError(t *testing.T) {
	withImage := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "bloom.so", Image: &hyperv1.ModuleImage{Reference: "example.com/bloom:1"}},
	}}}
	invalid := apierrors.NewInvalid(schema.GroupKind{Group: "apps", Kind: "StatefulSet"}, "test", field.ErrorList{
		field.Required(field.NewPath("spec", "template", "spec", "volumes").Index(2), "must specify a volume type"),
	})
	if err := ModuleImageVolumeError(withImage, invalid); err == nil || !errors.Is(err, invalid) ||
		!strings.Contains(err.Error(), "spec.modules[].image") {
		t.Errorf("ModuleImageVolumeError = %v, want it to name spec.modules[].image and wrap the API error", err)
	}
	if err := ModuleImageVolumeError(&hyperv1.Valkey{}, invalid); err != nil {
		t.Errorf("blamed module images on a Valkey without any: %v", err)
	}
	other := apierrors.NewInvalid(schema.GroupKind{Group: "apps", Kind: "StatefulSet"}, "test", field.ErrorList{
		field.Invalid(field.NewPath("spec", "replicas"), -1, "must be greater than or equal to 0"),
	})
	if err := ModuleImageVolumeError(withImage, other); err != nil {
		t.Errorf("blamed module images for an unrelated error: %v", err)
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
	for _, want := range []string{
		"\nloadmodule /usr/lib/valkey/libjson.so\n",
		"\nloadmodule /valkey/modules/1/bloom.so BF_CAPACITY 100\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("rendered valkey.conf is missing %q", want)
		}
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
	if got := podAnnotations(plain)[UserConfigHashAnnotation]; got != "886065fb38cd79fd" {
		t.Errorf("hash for a module without an image is %s, want the pre-image 886065fb38cd79fd", got)
	}
	withImage := plain.DeepCopy()
	withImage.Spec.Modules[0].Image = &hyperv1.ModuleImage{Reference: "example.com/m:1"}
	h1 := podAnnotations(withImage)[UserConfigHashAnnotation]
	if h1 == podAnnotations(plain)[UserConfigHashAnnotation] {
		t.Error("adding an image did not change the config hash")
	}
	withImage.Spec.Modules[0].Image.PullPolicy = corev1.PullIfNotPresent
	if podAnnotations(withImage)[UserConfigHashAnnotation] != h1 {
		t.Error("writing out the default pull policy changed the config hash")
	}
	withImage.Spec.Modules[0].Image.PullPolicy = corev1.PullAlways
	if podAnnotations(withImage)[UserConfigHashAnnotation] == h1 {
		t.Error("changing the pull policy did not change the config hash")
	}

	// Args that spell out an image's fields must not hash like the image.
	a := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "p", Args: []string{"x"}, Image: &hyperv1.ModuleImage{Reference: "r"}},
		{Path: "q", Image: &hyperv1.ModuleImage{Reference: "s"}},
	}}}
	b := &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{Modules: []hyperv1.ModuleConfig{
		{Path: "p", Args: []string{"x", "image", "r", "Always"}},
		{Path: "q", Image: &hyperv1.ModuleImage{Reference: "s"}},
	}}}
	if podAnnotations(a)[UserConfigHashAnnotation] == podAnnotations(b)[UserConfigHashAnnotation] {
		t.Error("a module with an image hashed like one whose args spell out the image")
	}

	// Edits that render the same valkey.conf and volumes must not roll pods.
	same := func(name string, edit func(*hyperv1.ModuleConfig)) {
		t.Helper()
		v := a.DeepCopy()
		edit(&v.Spec.Modules[1])
		if podAnnotations(v)[UserConfigHashAnnotation] != podAnnotations(a)[UserConfigHashAnnotation] {
			t.Errorf("%s changed the config hash", name)
		}
	}
	same("empty args instead of none", func(m *hyperv1.ModuleConfig) { m.Args = []string{} })
	same("an absolute path for the same file", func(m *hyperv1.ModuleConfig) { m.Path = "/q" })
	same("a path through ./", func(m *hyperv1.ModuleConfig) { m.Path = "./q" })
}
