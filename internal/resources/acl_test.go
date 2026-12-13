package resources

import (
	"slices"
	"strings"
	"testing"
	"time"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

func TestValkeyUserRules(t *testing.T) {
	spec := &hyperv1.ValkeyUserSpec{
		Keys:     []string{"orders:*", "~cache:*", "%R~logs:*", "allkeys"},
		Channels: []string{"orders.*", "&events.*"},
		Commands: []string{"+@read", "-@dangerous"},
		Rules:    []string{"(~audit:*  +get)"},
	}
	want := []string{"~orders:*", "~cache:*", "%R~logs:*", "allkeys", "&orders.*", "&events.*", "+@read", "-@dangerous", "(~audit:* +get)"}
	if got := ValkeyUserRules(spec); !slices.Equal(got, want) {
		t.Errorf("ValkeyUserRules = %q, want %q", got, want)
	}
	// A selector split over items is one rule, as the file reads back.
	split := &hyperv1.ValkeyUserSpec{Rules: []string{"+get", "(~a:*", "+set)", "()"}}
	rules := ValkeyUserRules(split)
	if want := []string{"+get", "(~a:* +set)", "()"}; !slices.Equal(rules, want) {
		t.Errorf("ValkeyUserRules = %q, want %q", rules, want)
	}
	file, _ := RenderACLFile([]string{"pw"}, InternalPasswords{}, []ACLUser{{Name: "u", Rules: rules}})
	if got := ParseACLFile(file)["u"].Rules; !slices.Equal(got, rules) {
		t.Errorf("ParseACLFile read back %q, want %q", got, rules)
	}
}

func TestACLFileRoundTrip(t *testing.T) {
	internal := InternalPasswords{Operator: "op", Replication: "repl", Exporter: "ex"}
	users := []ACLUser{
		{Name: "orders", Enabled: true, Hashes: []string{PasswordHash("new"), PasswordHash("old")}, Rules: []string{"~orders:*", "+@read"}},
		{Name: "off-user", Hashes: []string{PasswordHash("x")}, Rules: []string{"(~a:* +get)"}},
	}
	file, rev := RenderACLFile([]string{"pw", "", "pw"}, internal, users)
	if !strings.HasPrefix(file, "user default on "+PasswordHash("pw")+" ~* &* +@all\n") {
		t.Errorf("the default user isn't first with one password:\n%s", file)
	}
	if !strings.Contains(file, "user orders on "+PasswordHash("new")+" "+PasswordHash("old")+" ~orders:* +@read\n") ||
		!strings.Contains(file, "user off-user off "+PasswordHash("x")+" (~a:* +get)\n") {
		t.Errorf("users.acl lacks the users:\n%s", file)
	}
	if got := ACLFileRevision(file); got != rev || len(rev) != 16 {
		t.Errorf("ACLFileRevision = %q, want %q", got, rev)
	}
	parsed := ParseACLFile(file)
	if len(parsed) != 2 {
		t.Fatalf("ParseACLFile found %d users, want 2: %v", len(parsed), parsed)
	}
	for _, u := range users {
		got := parsed[u.Name]
		if got.Enabled != u.Enabled || !slices.Equal(got.Hashes, u.Hashes) || !slices.Equal(got.Rules, u.Rules) {
			t.Errorf("ParseACLFile(%s) = %+v, want %+v", u.Name, got, u)
		}
	}
	// The revision follows the content, and only the content.
	if _, again := RenderACLFile([]string{"pw"}, internal, users); again != rev {
		t.Error("the same users got another revision")
	}
	if _, other := RenderACLFile([]string{"pw"}, internal, users[:1]); other == rev {
		t.Error("other users got the same revision")
	}
}

func TestRotationsRoundTrip(t *testing.T) {
	if MarshalRotations(nil) != nil || UnmarshalRotations(nil) != nil {
		t.Error("no rotations aren't empty")
	}
	until := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	got := UnmarshalRotations(MarshalRotations(map[string]time.Time{"orders": until}))
	if !got["orders"].Equal(until) || len(got) != 1 {
		t.Errorf("rotations = %v", got)
	}
	if UnmarshalRotations([]byte("{")) != nil {
		t.Error("unreadable rotations aren't dropped")
	}
}

func TestOwnersRoundTrip(t *testing.T) {
	if MarshalOwners(nil) != nil || UnmarshalOwners(nil) != nil || UnmarshalOwners([]byte("{")) != nil {
		t.Error("no owners isn't nil")
	}
	if got := UnmarshalOwners(MarshalOwners(map[string]string{"orders": "uid"})); got["orders"] != "uid" || len(got) != 1 {
		t.Errorf("round trip = %v", got)
	}
}
