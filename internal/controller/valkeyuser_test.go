package controller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

func TestRotatePassword(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	grace := 5 * time.Minute
	for _, tc := range []struct {
		name      string
		had       []string
		until     time.Time
		grace     time.Duration
		want      []string
		wantUntil time.Time
	}{
		{name: "new user", want: []string{"#b"}},
		{name: "unchanged", had: []string{"#b"}, want: []string{"#b"}},
		{name: "rotated", had: []string{"#a"}, want: []string{"#b", "#a"}, wantUntil: now.Add(grace)},
		{name: "no grace", had: []string{"#a"}, grace: -1, want: []string{"#b"}},
		{name: "within grace", had: []string{"#b", "#a"}, until: now.Add(time.Minute), want: []string{"#b", "#a"}, wantUntil: now.Add(time.Minute)},
		{name: "grace over", had: []string{"#b", "#a"}, until: now.Add(-time.Second), want: []string{"#b"}},
		{name: "deadline lost", had: []string{"#b", "#a"}, want: []string{"#b"}},
		{name: "rotated again", had: []string{"#c", "#a", "#z"}, want: []string{"#b", "#c", "#a"}, wantUntil: now.Add(grace)},
		{name: "rotated back", had: []string{"#a", "#b"}, want: []string{"#b", "#a"}, wantUntil: now.Add(grace)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := grace
			if tc.grace != 0 {
				g = 0
			}
			got, until := rotatePassword("#b", tc.had, tc.until, g, now)
			if !slices.Equal(got, tc.want) || !until.Equal(tc.wantUntil) {
				t.Errorf("rotatePassword = %v until %v, want %v until %v", got, until, tc.want, tc.wantUntil)
			}
		})
	}
}

func TestUsernameOwners(t *testing.T) {
	t0 := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	t1 := metav1.NewTime(t0.Add(time.Hour))
	users := []hyperv1.ValkeyUser{
		{ObjectMeta: metav1.ObjectMeta{Name: "b", CreationTimestamp: t1}, Spec: hyperv1.ValkeyUserSpec{Username: "app"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "c", CreationTimestamp: t0}, Spec: hyperv1.ValkeyUserSpec{Username: "app"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "a", CreationTimestamp: t1}},
		{ObjectMeta: metav1.ObjectMeta{Name: "d", CreationTimestamp: t0}, Spec: hyperv1.ValkeyUserSpec{Username: "x"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "e", CreationTimestamp: t0}, Spec: hyperv1.ValkeyUserSpec{Username: "x"}},
	}
	owners := usernameOwners(users)
	got := make([]string, 0, len(owners))
	for _, o := range owners {
		got = append(got, o.Username()+"="+o.Name)
	}
	if want := []string{"a=a", "app=c", "x=d"}; !slices.Equal(got, want) {
		t.Errorf("usernameOwners = %v, want %v", got, want)
	}
}

func userFixture(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithStatusSubresource(&hyperv1.Valkey{}, &hyperv1.ValkeyUser{}).Build()
}

func testUser(name string, gen int64, accepted bool) *hyperv1.ValkeyUser {
	u := &hyperv1.ValkeyUser{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Generation: gen, UID: k8stypes.UID("uid-" + name)},
		Spec: hyperv1.ValkeyUserSpec{
			ValkeyRef: hyperv1.ValkeyRef{Name: "vk"},
			Keys:      []string{name + ":*"},
			Commands:  []string{"+@read"},
		},
	}
	if accepted {
		u.Status.AcceptedGeneration = gen
	}
	return u
}

func userSecret(name, password string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Data: map[string][]byte{"password": []byte(password)}}
}

func TestDesiredACL(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	aclNow = func() time.Time { return now }
	t.Cleanup(func() { aclNow = time.Now })
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}

	// Accepted, with its own Secret.
	own := testUser("own", 1, true)
	own.Spec.PasswordSecret = &hyperv1.UserPasswordSecret{Name: "own-pw", Key: "password"}
	// Its new spec isn't accepted yet: it keeps the rules in the file.
	pending := testUser("pending", 2, false)
	pending.Status.AcceptedGeneration = 1
	pending.Spec.PasswordSecret = &hyperv1.UserPasswordSecret{Name: "pending-pw", Key: "password"}
	// Turned off with its new spec: off at once, before the rules check.
	pending.Spec.Enabled = ptr.To(false)
	// Never accepted: not in the file.
	fresh := testUser("fresh", 1, false)
	// Generated Secret, but someone else's: no password yet.
	stolen := testUser("stolen", 1, true)
	// Being deleted.
	gone := testUser("gone", 1, true)
	gone.DeletionTimestamp = ptr.To(metav1.Now())
	gone.Finalizers = []string{valkeyUserFinalizer}
	// Another Valkey's.
	other := testUser("other", 1, true)
	other.Spec.ValkeyRef.Name = "vk2"
	// Off, with a generated Secret it controls.
	off := testUser("off", 1, true)
	off.Spec.Enabled = ptr.To(false)
	offSecret := userSecret(GeneratedUserSecretName(off), "off-pw")
	if err := controllerutil.SetControllerReference(off, offSecret, userScheme(t)); err != nil {
		t.Fatal(err)
	}
	// Takes over gone's username: neither gone's password nor its rules.
	heir := testUser("heir", 1, true)
	heir.Spec.Username = "gone"
	heir.Spec.PasswordSecret = &hyperv1.UserPasswordSecret{Name: "heir-pw", Key: "password"}
	// Takes over a username, its rules not accepted yet: not in the file.
	heir2 := testUser("heir2", 2, false)
	heir2.Status.AcceptedGeneration = 1
	heir2.Spec.Username = "pending2"
	heir2.Spec.PasswordSecret = &hyperv1.UserPasswordSecret{Name: "pending-pw", Key: "password"}

	file, _ := resources.RenderACLFile([]string{"pw"}, resources.InternalPasswords{}, []resources.ACLUser{
		{Name: "own", Enabled: true, Hashes: []string{resources.PasswordHash("old")}, Rules: []string{"~own:*", "+@read"}},
		{Name: "pending", Enabled: true, Hashes: []string{resources.PasswordHash("p")}, Rules: []string{"~old:*"}},
		{Name: "gone", Enabled: true, Hashes: []string{resources.PasswordHash("g")}, Rules: []string{"+@all"}},
		{Name: "pending2", Enabled: true, Hashes: []string{resources.PasswordHash("p2")}, Rules: []string{"+@all"}},
	})
	existing := &corev1.Secret{Data: map[string][]byte{
		resources.ACLFileKey: []byte(file),
		resources.ACLOwnersKey: resources.MarshalOwners(map[string]string{
			"own": string(own.UID), "pending": string(pending.UID), "gone": string(gone.UID), "pending2": "uid-deleted",
		}),
	}}

	c := userFixture(t, vk, own, pending, fresh, stolen, gone, other, off, offSecret, heir, heir2,
		userSecret("own-pw", "new"), userSecret("pending-pw", "p"), userSecret(GeneratedUserSecretName(stolen), "s"),
		userSecret("heir-pw", "h"))
	r := &ValkeyReconciler{Client: c}
	acl, err := r.desiredACL(context.Background(), vk, existing)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]resources.ACLUser{}
	names := make([]string, 0, len(acl.Users))
	for _, u := range acl.Users {
		got[u.Name] = u
		names = append(names, u.Name)
	}
	if want := []string{"gone", "off", "own", "pending"}; !slices.Equal(names, want) {
		t.Fatalf("users = %v, want %v", names, want)
	}
	if u := got["own"]; !slices.Equal(u.Hashes, []string{resources.PasswordHash("new"), resources.PasswordHash("old")}) ||
		!acl.Rotations["own"].Equal(now.Add(5*time.Minute)) {
		t.Errorf("own's password didn't rotate with grace: %v, rotations %v", u.Hashes, acl.Rotations)
	}
	if u := got["pending"]; !slices.Equal(u.Rules, []string{"~old:*"}) {
		t.Errorf("pending's unaccepted rules were written: %v", u.Rules)
	}
	if got["pending"].Enabled {
		t.Errorf("pending wasn't turned off until its rules are accepted")
	}
	if u := got["off"]; u.Enabled || !slices.Equal(u.Hashes, []string{resources.PasswordHash("off-pw")}) {
		t.Errorf("off = %+v", u)
	}
	if u := got["gone"]; !slices.Equal(u.Hashes, []string{resources.PasswordHash("h")}) ||
		!slices.Equal(u.Rules, resources.ValkeyUserRules(&heir.Spec)) || !acl.Rotations["gone"].IsZero() {
		t.Errorf("heir took over gone's password or rules: %+v, rotations %v", u, acl.Rotations)
	}
	if acl.Owners["gone"] != string(heir.UID) || acl.Owners["own"] != string(own.UID) || len(acl.Owners) != 4 {
		t.Errorf("owners = %v", acl.Owners)
	}
}

func userScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := hyperv1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestQuietTemplateACLFile(t *testing.T) {
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	live := &corev1.PodTemplateSpec{}
	desired := &corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{resources.ACLFileAnnotation: "yes"}}}
	if _, ok := quietTemplate(vk, live, desired, false).Annotations[resources.ACLFileAnnotation]; ok {
		t.Error("moving to the ACL file restarts the pods of a Valkey without users")
	}
	if _, ok := quietTemplate(vk, live, desired, true).Annotations[resources.ACLFileAnnotation]; !ok {
		t.Error("a ValkeyUser doesn't move the pods to the ACL file")
	}
	if _, ok := quietTemplate(vk, desired, desired, false).Annotations[resources.ACLFileAnnotation]; !ok {
		t.Error("pods on the ACL file are moved off it")
	}
	if !inputsChanged(live, desired) || inputsChanged(desired, desired) {
		t.Error("the ACL file isn't an input of the pod template")
	}
}

// userReconcileFixture is a ready Valkey with its auth.conf, and a user.
func userReconcileFixture(t *testing.T, u *hyperv1.ValkeyUser, objs ...client.Object) (*ValkeyUserReconciler, client.Client, *hyperv1.Valkey) {
	t.Helper()
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default", UID: "vk-uid"}}
	vk.Status.Ready = true
	c := userFixture(t, append(objs, vk, u)...)
	r := &ValkeyUserReconciler{Client: c, Scheme: c.Scheme(), Recorder: events.NewFakeRecorder(20),
		checkRules: func(context.Context, *hyperv1.Valkey, []string) error { return nil }}
	return r, c, vk
}

// writeACL renders the Valkey's auth.conf with the users as the Valkey's
// reconcile would, and marks the revision loaded when loaded is set.
func writeACL(t *testing.T, c client.Client, vk *hyperv1.Valkey, loaded bool) {
	t.Helper()
	ctx := context.Background()
	vr := &ValkeyReconciler{Client: c, Scheme: c.Scheme()}
	existing := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: resources.AuthConfSecretName(vk)}, existing); err != nil {
		existing = nil
	}
	acl, err := vr.desiredACL(ctx, vk, existing)
	if err != nil {
		t.Fatal(err)
	}
	internal := resources.InternalPasswords{Operator: "o", Replication: "r", Exporter: "e"}
	secret := resources.AuthConfSecret(vk, "pw", "", "", internal, acl)
	if err := controllerutil.SetControllerReference(vk, secret, c.Scheme()); err != nil {
		t.Fatal(err)
	}
	if existing == nil {
		if err := c.Create(ctx, secret); err != nil {
			t.Fatal(err)
		}
	} else {
		existing.Data, existing.Annotations = secret.Data, secret.Annotations
		if err := c.Update(ctx, existing); err != nil {
			t.Fatal(err)
		}
	}
	if loaded {
		cur := &hyperv1.Valkey{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(vk), cur); err != nil {
			t.Fatal(err)
		}
		cur.Status.ACLRevision = secret.Annotations[resources.ACLRevisionAnnotation]
		if err := c.Status().Update(ctx, cur); err != nil {
			t.Fatal(err)
		}
	}
}

func reconcileUser(t *testing.T, r *ValkeyUserReconciler, c client.Client, name string) *hyperv1.ValkeyUser {
	t.Helper()
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "default", Name: name}}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	u := &hyperv1.ValkeyUser{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, u); err != nil {
		t.Fatal(err)
	}
	return u
}

func userCondition(u *hyperv1.ValkeyUser, typ string) metav1.Condition {
	if c := meta.FindStatusCondition(u.Status.Conditions, typ); c != nil {
		return *c
	}
	return metav1.Condition{}
}

func TestValkeyUserLifecycle(t *testing.T) {
	ctx := context.Background()
	r, c, vk := userReconcileFixture(t, testUser("orders", 1, false))

	u := reconcileUser(t, r, c, "orders")
	if !controllerutil.ContainsFinalizer(u, valkeyUserFinalizer) {
		t.Error("no finalizer")
	}
	if u.Status.AcceptedGeneration != u.Generation || userCondition(u, hyperv1.ValkeyUserAccepted).Status != metav1.ConditionTrue {
		t.Errorf("rules not accepted: %+v", u.Status)
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "orders-valkey-user"}, secret); err != nil {
		t.Fatalf("no generated Secret: %v", err)
	}
	password := string(secret.Data["password"])
	if len(password) != generatedPasswordLength || string(secret.Data["username"]) != "orders" ||
		string(secret.Data["uri"]) != "redis://orders:"+password+"@vk.default.svc:6379" || !metav1.IsControlledBy(secret, u) {
		t.Errorf("generated Secret = %v", secret.Data)
	}
	if got := userCondition(u, hyperv1.ValkeyUserReady); got.Status != metav1.ConditionFalse || got.Reason != reasonUserApplying {
		t.Errorf("Ready before the ACL file = %+v", got)
	}

	// Written, not loaded yet.
	writeACL(t, c, vk, false)
	u = reconcileUser(t, r, c, "orders")
	if got := userCondition(u, hyperv1.ValkeyUserReady); got.Status != metav1.ConditionFalse || got.Message != "waiting for every node to load the ACL file" {
		t.Errorf("Ready before the load = %+v", got)
	}
	writeACL(t, c, vk, true)
	u = reconcileUser(t, r, c, "orders")
	if got := userCondition(u, hyperv1.ValkeyUserReady); got.Status != metav1.ConditionTrue {
		t.Errorf("Ready once loaded = %+v", got)
	}
	// The password is kept across reconciles.
	if err := c.Get(ctx, client.ObjectKeyFromObject(secret), secret); err != nil || string(secret.Data["password"]) != password {
		t.Error("the generated password changed")
	}

	// Deleting waits for the user to leave the file and the nodes.
	if err := c.Delete(ctx, u); err != nil {
		t.Fatal(err)
	}
	u = reconcileUser(t, r, c, "orders")
	if got := userCondition(u, hyperv1.ValkeyUserReady); got.Reason != reasonUserDeleting {
		t.Errorf("Ready while deleting = %+v", got)
	}
	writeACL(t, c, vk, false)
	u = reconcileUser(t, r, c, "orders")
	if got := userCondition(u, hyperv1.ValkeyUserReady); got.Message != "waiting for every node to load the ACL file without the user" {
		t.Errorf("Ready while deleting = %+v", got)
	}
	writeACL(t, c, vk, true)
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(u)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(u), u); err == nil {
		t.Errorf("the ValkeyUser outlived its user: %v", u.Finalizers)
	}
}

func TestValkeyUserRefusedRules(t *testing.T) {
	u := testUser("bad", 1, false)
	r, c, _ := userReconcileFixture(t, u)
	r.checkRules = func(context.Context, *hyperv1.Valkey, []string) error {
		return &rulesRefusedError{msg: "ERR Error in ACL SETUSER modifier '+nope'"}
	}
	got := reconcileUser(t, r, c, "bad")
	if got.Status.AcceptedGeneration != 0 || userCondition(got, hyperv1.ValkeyUserAccepted).Reason != reasonUserInvalidRules ||
		userCondition(got, hyperv1.ValkeyUserReady).Reason != reasonUserInvalidRules {
		t.Errorf("refused rules: %+v", got.Status)
	}

	// The Valkey can't be asked: waiting, not refused.
	r.checkRules = func(context.Context, *hyperv1.Valkey, []string) error { return errors.New("dial tcp: refused") }
	got = reconcileUser(t, r, c, "bad")
	if userCondition(got, hyperv1.ValkeyUserAccepted).Reason != reasonUserWaiting {
		t.Errorf("unreachable Valkey: %+v", got.Status)
	}
}

func TestValkeyUserConflicts(t *testing.T) {
	t0 := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	first := testUser("first", 1, true)
	first.Spec.Username = "app"
	first.CreationTimestamp = t0
	second := testUser("second", 1, false)
	second.Spec.Username = "app"
	second.CreationTimestamp = metav1.NewTime(t0.Add(time.Hour))
	r, c, _ := userReconcileFixture(t, second, first)
	got := reconcileUser(t, r, c, "second")
	if cond := userCondition(got, hyperv1.ValkeyUserReady); cond.Reason != reasonUserConflict {
		t.Errorf("conflict = %+v", cond)
	}

	// Another's Secret under the generated name is not taken over.
	third := testUser("third", 1, false)
	r, c, _ = userReconcileFixture(t, third, userSecret(GeneratedUserSecretName(third), "theirs"))
	got = reconcileUser(t, r, c, "third")
	if cond := userCondition(got, hyperv1.ValkeyUserSecretReady); cond.Reason != reasonSecretConflict {
		t.Errorf("SecretReady = %+v", cond)
	}
}

func TestValkeyUserUnsupported(t *testing.T) {
	u := testUser("anon", 1, false)
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "vk", Namespace: "default"}}
	vk.Spec.AnonymousAuth = true
	c := userFixture(t, vk, u)
	r := &ValkeyUserReconciler{Client: c, Scheme: c.Scheme(), Recorder: events.NewFakeRecorder(5)}
	got := reconcileUser(t, r, c, "anon")
	if cond := userCondition(got, hyperv1.ValkeyUserReady); cond.Reason != reasonUserUnsupported {
		t.Errorf("Ready = %+v", cond)
	}
}

func TestValkeyUserReleasedByHibernatingValkey(t *testing.T) {
	ctx := context.Background()
	u := testUser("sleepy", 1, true)
	u.Finalizers = []string{valkeyUserFinalizer}
	r, c, vk := userReconcileFixture(t, u)
	reconcileUser(t, r, c, "sleepy") // its Secret
	writeACL(t, c, vk, true)
	if got := reconcileUser(t, r, c, "sleepy"); userCondition(got, hyperv1.ValkeyUserReady).Status != metav1.ConditionTrue {
		t.Fatalf("not Ready: %+v", got.Status)
	}
	if err := c.Delete(ctx, u); err != nil {
		t.Fatal(err)
	}
	// The file still has the user, and a paused Valkey won't take it out.
	paused := &hyperv1.Valkey{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(vk), paused); err != nil {
		t.Fatal(err)
	}
	paused.Annotations = map[string]string{PausedAnnotation: annotationTrue}
	if err := c.Update(ctx, paused); err != nil {
		t.Fatal(err)
	}
	if got := reconcileUser(t, r, c, "sleepy"); userCondition(got, hyperv1.ValkeyUserReady).Reason != reasonUserDeleting {
		t.Errorf("a paused Valkey released the user: %+v", got.Status)
	}
	meta.SetStatusCondition(&paused.Status.Conditions, metav1.Condition{Type: ConditionHibernated, Status: metav1.ConditionTrue, Reason: "Hibernated"})
	if err := c.Status().Update(ctx, paused); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(u)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(u), u); err == nil {
		t.Error("a hibernating Valkey holds the user's deletion")
	}
}

// A deleted user whose username another ValkeyUser takes over is held until
// no node runs its own line.
func TestValkeyUserTakenOver(t *testing.T) {
	ctx := context.Background()
	t0 := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	first := testUser("first", 1, true)
	first.Spec.Username = "app"
	first.CreationTimestamp = t0
	first.Finalizers = []string{valkeyUserFinalizer}
	second := testUser("second", 1, false)
	second.Spec.Username = "app"
	second.CreationTimestamp = metav1.NewTime(t0.Add(time.Hour))
	r, c, vk := userReconcileFixture(t, first, second)
	reconcileUser(t, r, c, "first") // its Secret
	writeACL(t, c, vk, true)
	if err := c.Delete(ctx, first); err != nil {
		t.Fatal(err)
	}
	// second takes over, and is accepted, before the file drops first.
	reconcileUser(t, r, c, "second")
	if got := reconcileUser(t, r, c, "first"); userCondition(got, hyperv1.ValkeyUserReady).Reason != reasonUserDeleting {
		t.Errorf("first released while the nodes run its line: %+v", got.Status)
	}
	writeACL(t, c, vk, false)
	if got := reconcileUser(t, r, c, "first"); userCondition(got, hyperv1.ValkeyUserReady).Reason != reasonUserDeleting {
		t.Errorf("first released before the nodes loaded the file without it: %+v", got.Status)
	}
	writeACL(t, c, vk, true)
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(first)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(first), first); err == nil {
		t.Errorf("first outlived its line: %v", first.Finalizers)
	}
}
