package resources

import (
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
		{"no image", 0, hyperv1.ModuleConfig{Path: "/usr/lib/valkey/libjson.so"}, "/usr/lib/valkey/libjson.so"},
		{"image, relative path", 2, hyperv1.ModuleConfig{Path: "lib/bloom.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/2/lib/bloom.so"},
		{"image, absolute path", 0, hyperv1.ModuleConfig{Path: "/bloom.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/0/bloom.so"},
		{"image, path escaping the mount", 1, hyperv1.ModuleConfig{Path: "lib/../../../etc/x.so", Image: &hyperv1.ModuleImage{Reference: "x"}}, "/valkey/modules/1/etc/x.so"},
	} {
		if got := modulePath(tc.i, tc.m); got != tc.want {
			t.Errorf("%s: modulePath = %q, want %q", tc.name, got, tc.want)
		}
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
	withImage.Spec.Modules[0].Image.PullPolicy = corev1.PullAlways
	if podAnnotations(withImage)[UserConfigHashAnnotation] == h1 {
		t.Error("changing the pull policy did not change the config hash")
	}
}
