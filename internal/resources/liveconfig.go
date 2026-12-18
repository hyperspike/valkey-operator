package resources

import (
	"slices"
	"strconv"
	"strings"
)

// liveDirective is a directive the operator applies live.
type liveDirective struct {
	name string
	// size is set for a directive that takes a size, which CONFIG GET
	// reports in bytes.
	size bool
	// builtin is Valkey's own default, as CONFIG GET reports it on Valkey
	// 8.0 and later.
	builtin string
	// valkey7 is the default on Valkey 7, where 8.0 changed it.
	valkey7 string
}

// liveTable lists the directives the operator applies live (see
// LiveDirectives).
var liveTable = []liveDirective{
	{name: "active-expire-effort", builtin: "1"},
	{name: "activedefrag", builtin: "no"},
	{name: "busy-reply-threshold", builtin: "5000"},
	{name: "client-query-buffer-limit", size: true, builtin: "1073741824"},
	{name: "hash-max-listpack-entries", builtin: "512"},
	{name: "hash-max-listpack-value", builtin: "64"},
	{name: "hz", builtin: "10"},
	{name: "latency-monitor-threshold", builtin: "0"},
	{name: "lazyfree-lazy-eviction", builtin: envYes, valkey7: "no"},
	{name: "lazyfree-lazy-expire", builtin: envYes, valkey7: "no"},
	{name: "lazyfree-lazy-server-del", builtin: envYes, valkey7: "no"},
	{name: "lazyfree-lazy-user-del", builtin: envYes, valkey7: "no"},
	{name: "lazyfree-lazy-user-flush", builtin: envYes, valkey7: "no"},
	{name: "list-max-listpack-size", builtin: "-2"},
	{name: "maxclients", builtin: "10000"},
	{name: "maxmemory", size: true, builtin: "0"},
	{name: "maxmemory-eviction-tenacity", builtin: "10"},
	{name: "maxmemory-policy", builtin: "noeviction"},
	{name: "maxmemory-samples", builtin: "5"},
	{name: "notify-keyspace-events", builtin: ""},
	{name: "proto-max-bulk-len", size: true, builtin: "536870912"},
	{name: "repl-backlog-size", size: true, builtin: "10485760", valkey7: "1048576"},
	{name: "set-max-intset-entries", builtin: "512"},
	{name: "set-max-listpack-entries", builtin: "128"},
	{name: "slowlog-log-slower-than", builtin: "10000"},
	{name: "slowlog-max-len", builtin: "128"},
	{name: "tcp-keepalive", builtin: "300"},
	{name: "timeout", builtin: "0"},
	{name: "zset-max-listpack-entries", builtin: "128"},
	{name: "zset-max-listpack-value", builtin: "64"},
}

// LiveDirectives are the valkey.conf directives that the operator applies to
// running nodes with CONFIG SET when spec.extraConfig adds them or changes
// their value, instead of rolling the pods. Each takes a single value,
// is mutable at runtime on every supported Valkey version, and touches
// nothing the operator relies on (ports, TLS, cluster membership, the data
// directory, persistence or authentication).
var LiveDirectives = func() []string {
	out := make([]string, len(liveTable))
	for i, d := range liveTable {
		out[i] = d.name
	}
	return out
}()

// lookupLive returns the entry of liveTable for directive.
func lookupLive(directive string) (liveDirective, bool) {
	i := slices.IndexFunc(liveTable, func(d liveDirective) bool { return d.name == directive })
	if i < 0 {
		return liveDirective{}, false
	}
	return liveTable[i], true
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
	if d, _ := lookupLive(directive); d.size {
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

// confLive is what the operator's valkey.conf, before extraConfig, sets the
// live directives to. None of those lines depends on the spec.
var confLive = func() map[string]string {
	tmpl, err := scripts.ReadFile("scripts/valkey.conf")
	if err != nil {
		panic(err)
	}
	m := map[string]string{}
	for _, s := range LiveSettings(string(tmpl)) {
		m[s.Directive] = s.Value
	}
	return m
}()

// StartValue returns the value a node starts with for a live directive that
// extraConfig doesn't set: the one the operator's valkey.conf gives it, or
// else Valkey's built-in default for the node's major version. It reports
// false for a directive whose default changed between versions when the
// version is unknown (0).
func StartValue(directive string, major int) (string, bool) {
	if v, ok := confLive[directive]; ok {
		return v, true
	}
	d, ok := lookupLive(directive)
	switch {
	case !ok:
		return "", false
	case d.valkey7 == "":
		return d.builtin, true
	case major == 0:
		return "", false
	case major < 8:
		return d.valkey7, true
	}
	return d.builtin, true
}

// SetsDirective reports whether a line of extraConfig sets directive, live
// or not: one in a form LiveSettings doesn't take still ends up in
// valkey.conf.
func SetsDirective(extraConfig, directive string) bool {
	for _, line := range strings.Split(extraConfig, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], directive) {
			return true
		}
	}
	return false
}
