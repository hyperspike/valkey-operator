package resources

import (
	"reflect"
	"testing"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestLiveSettings(t *testing.T) {
	extra := `maxmemory 2gb
# maxmemory 1gb
MAXMEMORY-POLICY allkeys-lru
io-threads 4
notify-keyspace-events ""
timeout 10
timeout 20
client-output-buffer-limit pubsub 32mb 8mb 60
slowlog-max-len "a b"
hz "x\"y"`
	want := []LiveSetting{
		{"maxmemory", "2gb"},
		{"maxmemory-policy", "allkeys-lru"},
		{"notify-keyspace-events", ""},
		{"timeout", "20"},
		{"slowlog-max-len", "a b"},
	}
	if got := LiveSettings(extra); !reflect.DeepEqual(got, want) {
		t.Errorf("LiveSettings = %q, want %q", got, want)
	}
	if got := LiveSettings("io-threads 4\nsave \"\""); got != nil {
		t.Errorf("LiveSettings without live directives = %q", got)
	}
}

func TestWithoutLiveValues(t *testing.T) {
	a := withoutLiveValues("maxmemory 1gb\nio-threads 4")
	b := withoutLiveValues("maxmemory   3mb\nio-threads 4")
	if a != b {
		t.Errorf("live values left in: %q, %q", a, b)
	}
	if withoutLiveValues("io-threads 4") != "io-threads 4" {
		t.Error("an extraConfig without live directives changed")
	}
}

func TestSameLiveValue(t *testing.T) {
	tests := []struct {
		directive, live, want string
		same                  bool
	}{
		{"maxmemory", "2147483648", "2gb", true},
		{"maxmemory", "2000000000", "2g", true},
		{"maxmemory", "2000000000", "2gb", false},
		{"repl-backlog-size", "1048576", "1MB", true},
		{"maxmemory-policy", "allkeys-lru", "ALLKEYS-LRU", true},
		{"timeout", "0", "10", false},
		{"timeout", "10", "10k", false},
		{"maxmemory", "0", "zero", false},
		{"notify-keyspace-events", "xE", "Ex", true},
		{"notify-keyspace-events", "xE", "Kx", false},
	}
	for _, tt := range tests {
		if got := SameLiveValue(tt.directive, tt.live, tt.want); got != tt.same {
			t.Errorf("SameLiveValue(%q, %q, %q) = %v", tt.directive, tt.live, tt.want, got)
		}
	}
}

func TestAddLiveDirectives(t *testing.T) {
	with := func(extra string) *hyperv1.Valkey {
		return &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{ExtraConfig: extra}}
	}
	legacy := func(extra string) string { return hashUserConfig(with(extra), withoutLiveValues(extra)) }
	tests := []struct{ name, recorded, now, want string }{
		{"none", NoUserConfigShape, "", NoUserConfigShape},
		{"first", NoUserConfigShape, "hz 20", UserConfigShape(with("hz 20"))},
		{"keeps the rest and what is gone", UserConfigShape(with("io-threads 2\ntimeout 5")), "io-threads 4\nhz 20",
			UserConfigShape(with("io-threads 2\nhz 20\ntimeout 5"))},
		{"listed already", UserConfigShape(with("hz 20")), "hz 30", UserConfigShape(with("hz 20"))},
		{"legacy, matching", legacy("hz 20"), "hz 30", UserConfigShape(with("hz 30"))},
		{"legacy, other", legacy("hz 20"), "hz 20\ntimeout 5", legacy("hz 20")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AddLiveDirectives(tt.recorded, with(tt.now)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRestartConfigHash(t *testing.T) {
	hash := "abc"
	// Without a hash of its own: the spec has no user config left.
	for _, step := range []struct{ desired, want string }{
		{"", "restart-1-"}, {"abc", "restart-2-abc"}, {"abc", "restart-3-abc"},
	} {
		hash = RestartConfigHash(hash, step.desired)
		if hash != step.want || !IsRestartConfigHash(hash) {
			t.Errorf("got %q, want %q", hash, step.want)
		}
	}
	if IsRestartConfigHash("abc") {
		t.Error("the hash of a spec counts as a restart hash")
	}
}

func TestCompareUserConfigShape(t *testing.T) {
	with := func(extra string) *hyperv1.Valkey {
		return &hyperv1.Valkey{Spec: hyperv1.ValkeySpec{ExtraConfig: extra}}
	}
	// As operators before shapes listed the live directives recorded it.
	legacy := func(extra string) string { return hashUserConfig(with(extra), withoutLiveValues(extra)) }
	tests := []struct {
		name, recorded, now string
		same, removed       bool
	}{
		{"new value", UserConfigShape(with("hz 10")), "hz 20", true, false},
		{"live added", UserConfigShape(with("io-threads 4")), "io-threads 4\nhz 20\n", true, false},
		{"live added first", UserConfigShape(with("hz 20")), "timeout 5\nhz 20", true, false},
		{"first extraConfig", NoUserConfigShape, "hz 20\n", true, false},
		{"first extraConfig needs a restart", NoUserConfigShape, "hz 20\nio-threads 4", false, false},
		{"other added", UserConfigShape(with("hz 20")), "hz 20\nio-threads 4", false, false},
		{"live removed", UserConfigShape(with("hz 20\ntimeout 5")), "hz 20", false, true},
		{"all removed", UserConfigShape(with("hz 20")), "", false, true},
		{"live swapped", UserConfigShape(with("hz 20")), "timeout 5", false, true},
		{"legacy, unchanged", legacy("hz 20\n"), "hz 20\n", true, false},
		{"legacy, new value", legacy("hz 20\n"), "hz 30\n", true, false},
		{"legacy, live added", legacy("hz 20\n"), "hz 20\ntimeout 5\n", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			same, removed := CompareUserConfigShape(tt.recorded, with(tt.now))
			if same != tt.same || removed != tt.removed {
				t.Errorf("got same=%v removed=%v, want same=%v removed=%v", same, removed, tt.same, tt.removed)
			}
		})
	}
}

func TestStartValue(t *testing.T) {
	cases := []struct {
		directive string
		major     int
		want      string
		ok        bool
	}{
		{"maxmemory-policy", 9, "noeviction", true},
		{"maxmemory-policy", 0, "noeviction", true},
		// Set by the operator's valkey.conf, whatever the version.
		{"timeout", 9, "0", true},
		{"lazyfree-lazy-eviction", 9, "no", true},
		{"notify-keyspace-events", 9, "", true},
		// Changed in Valkey 8.0.
		{"repl-backlog-size", 9, "10485760", true},
		{"repl-backlog-size", 7, "1048576", true},
		{"repl-backlog-size", 0, "", false},
		{"io-threads", 9, "", false},
	}
	for _, c := range cases {
		got, ok := StartValue(c.directive, c.major)
		if got != c.want || ok != c.ok {
			t.Errorf("StartValue(%s, %d) = %q, %v; want %q, %v", c.directive, c.major, got, ok, c.want, c.ok)
		}
	}
}

func TestConfLiveMatchesRenderedConf(t *testing.T) {
	// The template's live lines are outside its conditionals: every spec
	// renders them the same.
	for _, v := range []*hyperv1.Valkey{
		{},
		{Spec: hyperv1.ValkeySpec{Standalone: true}},
		{Spec: hyperv1.ValkeySpec{TLS: true}},
	} {
		conf, err := ValkeyConf(v, PersistenceConf{})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, s := range LiveSettings(conf) {
			got[s.Directive] = s.Value
		}
		if !reflect.DeepEqual(got, confLive) {
			t.Errorf("rendered live values %v, want %v", got, confLive)
		}
	}
}

func TestSetsDirective(t *testing.T) {
	extra := "maxmemory 2gb\n  Maxmemory-Policy   \"allkeys-lru\" extra\n# hz 20"
	for d, want := range map[string]bool{"maxmemory": true, "maxmemory-policy": true, "hz": false, "timeout": false} {
		if got := SetsDirective(extra, d); got != want {
			t.Errorf("SetsDirective(%s) = %v, want %v", d, got, want)
		}
	}
}
