package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// The ACL file.
//
// A Valkey that runs the internal users starts with an aclfile: users.acl,
// a key of the auth.conf Secret, mounted next to auth.conf. It defines the
// default user (the Valkey's password), the internal users and every
// ValkeyUser. The operator rewrites it when a user changes, and has each
// node ACL LOAD it once the kubelet has refreshed its copy. ACL SETUSER and
// ACL SAVE are not used for these users: the file is the source of truth, and
// any change made by hand is gone at the next load.
//
// The file ends with a user that names its revision: _revision-<hash>, off
// and without a password. A node that lists it runs this file; one that
// doesn't still runs an older one, as after an ACL LOAD of a copy the
// kubelet hadn't refreshed yet.
const (
	ACLFileKey  = "users.acl"
	ACLFilePath = AuthConfMountPath + "/" + ACLFileKey
	// ACLRotationsKey holds, as JSON, until when each user whose password
	// changed keeps its previous ones: {"orders": "2026-12-13T10:00:00Z"}.
	ACLRotationsKey = "acl-rotations"
	// ACLOwnersKey holds, as JSON, the UID of the ValkeyUser each user of
	// the file belongs to: {"orders": "<uid>"}. A user that passes to another
	// ValkeyUser (one with the same username, once the first is deleted)
	// doesn't keep the first one's password or rules.
	ACLOwnersKey = "acl-owners"
	// ACLRevisionAnnotation is the revision of users.acl, on the auth.conf
	// Secret.
	ACLRevisionAnnotation = "hyperspike.io/acl-revision"
	// ACLRevisionUserPrefix starts the name of the user that names the
	// file's revision.
	ACLRevisionUserPrefix = "_revision-"
	// ACLFileAnnotation is on the pod template of pods that must start with
	// the ACL file: those of a Valkey with ValkeyUsers. Pods from before the
	// ACL file read the users from auth.conf, and pick the file up when they
	// restart; until a ValkeyUser needs it, nothing restarts them for it.
	ACLFileAnnotation = "hyperspike.io/acl-file"
)

// ACLUser is one user of users.acl other than the default and internal ones.
type ACLUser struct {
	Name    string
	Enabled bool
	// Hashes are the SHA-256 hashes of its passwords (PasswordHash), the
	// current one first.
	Hashes []string
	// Rules grant it keys, channels and commands.
	Rules []string
}

// ACL is what users.acl holds besides the default and internal users.
type ACL struct {
	// Users, by name.
	Users []ACLUser
	// Rotations are until when users keep their previous passwords.
	Rotations map[string]time.Time
	// Owners are the UIDs of the ValkeyUsers the users belong to.
	Owners map[string]string
}

// ValkeyUserRules are the ACL rules a ValkeyUser's spec grants, in order:
// keys, channels, commands, then rules.
func ValkeyUserRules(spec *hyperv1.ValkeyUserSpec) []string {
	out := make([]string, 0, len(spec.Keys)+len(spec.Channels)+len(spec.Commands)+len(spec.Rules))
	for _, k := range spec.Keys {
		if !strings.HasPrefix(k, "~") && !strings.HasPrefix(k, "%") && k != "allkeys" && k != "resetkeys" {
			k = "~" + k
		}
		out = append(out, k)
	}
	for _, c := range spec.Channels {
		if !strings.HasPrefix(c, "&") && c != "allchannels" && c != "resetchannels" {
			c = "&" + c
		}
		out = append(out, c)
	}
	out = append(out, spec.Commands...)
	rules := make([]string, 0, len(spec.Rules))
	for _, r := range spec.Rules {
		// A selector's words are split on spaces when the file is read.
		rules = append(rules, strings.Fields(r)...)
	}
	// Valkey joins a selector split over several items, "(~a:*" "+get)",
	// both in ACL SETUSER and in the file, so ParseACLFile reads it back as
	// one rule: so is it here.
	return append(out, mergeSelectors(rules)...)
}

// RenderACLFile renders users.acl: the default user with the hashes of
// defaultPasswords (empty ones skipped), the internal users, then users. It
// returns the file and its revision.
func RenderACLFile(defaultPasswords []string, internal InternalPasswords, users []ACLUser) (string, string) {
	var b strings.Builder
	b.WriteString("user default on")
	for _, pw := range dedupe(defaultPasswords) {
		b.WriteString(" " + PasswordHash(pw))
	}
	b.WriteString(" ~* &* +@all\n")
	for _, u := range internal.Users() {
		b.WriteString("user " + u.Name + " on " + PasswordHash(u.Password) + " " + strings.Join(u.Rules, " ") + "\n")
	}
	for _, u := range users {
		b.WriteString(aclUserLine(u) + "\n")
	}
	sum := sha256.Sum256([]byte(b.String()))
	rev := hex.EncodeToString(sum[:])[:16]
	b.WriteString("user " + ACLRevisionUserPrefix + rev + " off\n")
	return b.String(), rev
}

func aclUserLine(u ACLUser) string {
	state := "off"
	if u.Enabled {
		state = "on"
	}
	parts := append([]string{"user", u.Name, state}, u.Hashes...)
	return strings.Join(append(parts, u.Rules...), " ")
}

// ParseACLFile reads back the users RenderACLFile wrote, other than the
// default, internal and revision users.
func ParseACLFile(content string) map[string]ACLUser {
	out := map[string]ACLUser{}
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "user" || f[1] == "default" || strings.HasPrefix(f[1], "_") {
			continue
		}
		u := ACLUser{Name: f[1], Enabled: f[2] == "on"}
		rest := f[3:]
		for len(rest) > 0 && strings.HasPrefix(rest[0], "#") {
			u.Hashes = append(u.Hashes, rest[0])
			rest = rest[1:]
		}
		u.Rules = mergeSelectors(rest)
		out[u.Name] = u
	}
	return out
}

// mergeSelectors joins the words of a selector, "(~a:* +get)", into one
// rule, as Valkey does when it reads the file.
func mergeSelectors(words []string) []string {
	out := make([]string, 0, len(words))
	open := -1
	for _, w := range words {
		switch {
		case open >= 0:
			out[open] += " " + w
			if strings.HasSuffix(w, ")") {
				open = -1
			}
		case strings.HasPrefix(w, "(") && !strings.HasSuffix(w, ")"):
			open = len(out)
			out = append(out, w)
		default:
			out = append(out, w)
		}
	}
	return out
}

// ACLFileRevision is the revision RenderACLFile gave the file, "" for none.
func ACLFileRevision(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if name, ok := strings.CutPrefix(line, "user "+ACLRevisionUserPrefix); ok {
			if rev, _, ok := strings.Cut(name, " "); ok {
				return rev
			}
		}
	}
	return ""
}

// MarshalRotations encodes ACL.Rotations for the auth.conf Secret; nil for
// none.
func MarshalRotations(r map[string]time.Time) []byte {
	if len(r) == 0 {
		return nil
	}
	out := make(map[string]string, len(r))
	for k, v := range r {
		out[k] = v.UTC().Format(time.RFC3339)
	}
	b, _ := json.Marshal(out) // a map of strings always marshals
	return b
}

// UnmarshalRotations decodes MarshalRotations; what it can't read is
// dropped, which ends those rotations.
func UnmarshalRotations(b []byte) map[string]time.Time {
	if len(b) == 0 {
		return nil
	}
	var in map[string]string
	if json.Unmarshal(b, &in) != nil {
		return nil
	}
	out := make(map[string]time.Time, len(in))
	for k, v := range in {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			out[k] = t
		}
	}
	return out
}

// MarshalOwners encodes ACL.Owners for the auth.conf Secret; nil for none.
func MarshalOwners(o map[string]string) []byte {
	if len(o) == 0 {
		return nil
	}
	b, _ := json.Marshal(o) // a map of strings always marshals
	return b
}

// UnmarshalOwners decodes MarshalOwners; nil for what it can't read.
func UnmarshalOwners(b []byte) map[string]string {
	var out map[string]string
	if len(b) == 0 || json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func dedupe(ss []string) []string {
	var out []string
	for _, s := range ss {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
