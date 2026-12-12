package resources

import (
	"reflect"
	"testing"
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
