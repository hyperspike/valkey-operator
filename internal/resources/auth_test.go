package resources

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

func TestQuoteConfValue(t *testing.T) {
	for in, want := range map[string]string{
		"hunter2":        `"hunter2"`,
		`a"b`:            `"a\"b"`,
		`a\b`:            `"a\\b"`,
		"a b":            `"a b"`,
		"line\nbreak":    `"line\x0abreak"`,
		"caf\xc3\xa9":    `"caf\xc3\xa9"`,
		"-Abc0123456789": `"-Abc0123456789"`,
	} {
		if got := quoteConfValue(in); got != want {
			t.Errorf("quoteConfValue(%q) = %s, want %s", in, got, want)
		}
	}
	if got, want := renderAuthConf(`p"w`, InternalPasswords{}), "requirepass \"p\\\"w\"\nprimaryauth \"p\\\"w\"\n"; got != want {
		t.Errorf("renderAuthConf = %q, want %q", got, want)
	}
}

func TestRenderAuthConfInternalUsers(t *testing.T) {
	internal := InternalPasswords{Operator: "op", Replication: `re"pl`, Exporter: "ex"}
	got := renderAuthConf("pw", internal)
	for _, want := range []string{
		"requirepass \"pw\"\n",
		"user _operator on " + PasswordHash("op") + " ~* &* +@all\n",
		"user _replication on " + PasswordHash(`re"pl`) + " -@all +psync +sync +replconf +ping\n",
		"user _exporter on " + PasswordHash("ex") + " -@all +@connection ",
		"primaryuser _replication\nprimaryauth \"re\\\"pl\"\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("auth.conf lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "op ") || strings.Contains(got, "ex ") {
		t.Errorf("auth.conf holds a user's password in the clear:\n%s", got)
	}
	if PasswordHash("a") != "#ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb" {
		t.Error("PasswordHash is not #<sha256>")
	}
}

func TestInternalUsersFor(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk"}}
	if !InternalUsers(vk) {
		t.Error("a password-protected Valkey has no internal users")
	}
	anon := vk.DeepCopy()
	anon.Spec.AnonymousAuth = true
	if InternalUsers(anon) {
		t.Error("an anonymous Valkey has internal users")
	}
	member := vk.DeepCopy()
	member.Spec.Global = &hyperv1.GlobalMembership{}
	if InternalUsers(member) {
		t.Error("a global member has internal users")
	}
	if c := Exporter(vk, &globalcfg.Config{}); !envHas(c.Env, "REDIS_USER") {
		t.Error("the exporter doesn't read as _exporter")
	}
	if c := Exporter(member, &globalcfg.Config{}); envHas(c.Env, "REDIS_USER") {
		t.Error("a global member's exporter reads as _exporter")
	}
}

func envHas(env []corev1.EnvVar, name string) bool {
	for _, e := range env {
		if e.Name == name {
			return true
		}
	}
	return false
}
