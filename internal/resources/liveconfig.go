package resources

import (
	"slices"
	"strconv"
	"strings"
)

// LiveDirectives are the valkey.conf directives that the operator applies to
// running nodes with CONFIG SET when spec.extraConfig adds them or changes
// their value, instead of rolling the pods. Each takes a single value,
// is mutable at runtime on every supported Valkey version, and touches
// nothing the operator relies on (ports, TLS, cluster membership, the data
// directory, persistence or authentication).
var LiveDirectives = []string{
	"active-expire-effort",
	"activedefrag",
	"busy-reply-threshold",
	"client-query-buffer-limit",
	"hash-max-listpack-entries",
	"hash-max-listpack-value",
	"hz",
	"latency-monitor-threshold",
	"lazyfree-lazy-eviction",
	"lazyfree-lazy-expire",
	"lazyfree-lazy-server-del",
	"lazyfree-lazy-user-del",
	"lazyfree-lazy-user-flush",
	"list-max-listpack-size",
	"maxclients",
	"maxmemory",
	"maxmemory-eviction-tenacity",
	"maxmemory-policy",
	"maxmemory-samples",
	"notify-keyspace-events",
	"proto-max-bulk-len",
	"repl-backlog-size",
	"set-max-intset-entries",
	"set-max-listpack-entries",
	"slowlog-log-slower-than",
	"slowlog-max-len",
	"tcp-keepalive",
	"timeout",
	"zset-max-listpack-entries",
	"zset-max-listpack-value",
}

// memoryDirectives take a size, which CONFIG GET reports in bytes.
var memoryDirectives = []string{
	"client-query-buffer-limit",
	"maxmemory",
	"proto-max-bulk-len",
	"repl-backlog-size",
}

// LiveSetting is one directive of extraConfig the operator applies live.
type LiveSetting struct {
	Directive string
	Value     string
}

// liveLine parses one line of extraConfig. It reports the directive and its
// value if the line sets a live directive to a single value.
func liveLine(line string) (LiveSetting, bool) {
	f := strings.Fields(line)
	if len(f) < 2 || strings.HasPrefix(f[0], "#") {
		return LiveSetting{}, false
	}
	d := strings.ToLower(f[0])
	if !slices.Contains(LiveDirectives, d) {
		return LiveSetting{}, false
	}
	// The rest of the line, as valkey.conf reads it: one bare word, or one
	// quoted string without escapes.
	rest := strings.TrimSpace(strings.TrimSpace(line)[len(f[0]):])
	switch {
	case len(rest) >= 2 && (rest[0] == '"' || rest[0] == '\'') && rest[len(rest)-1] == rest[0]:
		v := rest[1 : len(rest)-1]
		if strings.ContainsAny(v, `"'\`) {
			return LiveSetting{}, false
		}
		return LiveSetting{Directive: d, Value: v}, true
	case len(f) == 2 && !strings.ContainsAny(rest, `"'\`):
		return LiveSetting{Directive: d, Value: rest}, true
	}
	return LiveSetting{}, false
}

// LiveSettings returns what extraConfig sets the live directives to, in the
// order they first appear. A directive set more than once takes its last
// value, as in valkey.conf.
func LiveSettings(extraConfig string) []LiveSetting {
	var out []LiveSetting
	for _, line := range strings.Split(extraConfig, "\n") {
		s, ok := liveLine(line)
		if !ok {
			continue
		}
		if i := slices.IndexFunc(out, func(o LiveSetting) bool { return o.Directive == s.Directive }); i >= 0 {
			out[i].Value = s.Value
			continue
		}
		out = append(out, s)
	}
	return out
}

// withoutLiveLines returns extraConfig without the lines that set a live
// directive, and without blank lines, so adding one changes nothing else.
func withoutLiveLines(extraConfig string) string {
	var keep []string
	for _, line := range strings.Split(extraConfig, "\n") {
		if _, ok := liveLine(line); !ok && strings.TrimSpace(line) != "" {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

// withoutLiveValues returns extraConfig with the value of every live
// directive taken out, which is what a shape from before shapes listed the
// live directives covers (see CompareUserConfigShape).
func withoutLiveValues(extraConfig string) string {
	lines := strings.Split(extraConfig, "\n")
	for i, line := range lines {
		if s, ok := liveLine(line); ok {
			lines[i] = s.Directive + " <live>"
		}
	}
	return strings.Join(lines, "\n")
}

// SameLiveValue reports whether a value CONFIG GET returned for directive is
// the one extraConfig sets. Sizes are compared in bytes, keyspace event
// flags in any order, and words without regard to case.
func SameLiveValue(directive, live, want string) bool {
	if strings.EqualFold(live, want) {
		return true
	}
	if directive == "notify-keyspace-events" {
		// Read back with the same flags in another order.
		l, w := []rune(live), []rune(want)
		slices.Sort(l)
		slices.Sort(w)
		return string(l) == string(w)
	}
	if slices.Contains(memoryDirectives, directive) {
		l, lok := memToBytes(live)
		w, wok := memToBytes(want)
		return lok && wok && l == w
	}
	return false
}

// memToBytes parses a size as valkey.conf does: 1k is 1000 bytes and 1kb is
// 1024.
func memToBytes(s string) (uint64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	units := []struct {
		suffix string
		mul    uint64
	}{
		{"gb", 1 << 30}, {"mb", 1 << 20}, {"kb", 1 << 10},
		{"g", 1000 * 1000 * 1000}, {"m", 1000 * 1000}, {"k", 1000}, {"b", 1},
	}
	mul := uint64(1)
	for _, u := range units {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mul = n, u.mul
			break
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n * mul, true
}
