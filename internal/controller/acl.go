package controller

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// ValkeyUsers.
//
// Every ValkeyUser of a Valkey is a line of users.acl (see
// resources/acl.go), which upsertAuthConf writes with auth.conf. The
// ValkeyUser controller checks a user's rules against the Valkey first and
// records the generation it accepted: the file only ever holds rules a node
// took, since a node whose ACL file has an error refuses to start. A spec it
// refused leaves the user as it was.
//
// aclPhase then has each node ACL LOAD the file, once its copy is the one the
// operator wrote, which the revision user tells.

// UsersAppliedCondition is True when every node runs the ACL file the
// operator last wrote. It is absent from a Valkey without ValkeyUsers.
const UsersAppliedCondition = "UsersApplied"

const (
	// aclRetry is how soon nodes that couldn't load the ACL file are tried
	// again.
	aclRetry = 30 * time.Second
	// aclWait is how soon nodes that don't run the ACL file yet (a copy the
	// kubelet hasn't refreshed, a pod still to restart) are looked at again.
	aclWait = 10 * time.Second
	// maxPreviousPasswords is how many previous passwords a user keeps
	// through rotations close together.
	maxPreviousPasswords = 2
	// generatedPasswordKey is the key of the password in a Secret the
	// operator generated.
	generatedPasswordKey = "password"
)

// aclNow is the clock of password rotations, replaced in tests.
var aclNow = time.Now

// valkeyUsersOf lists the ValkeyUsers of a Valkey that are not being
// deleted.
func valkeyUsersOf(ctx context.Context, c client.Reader, valkey *hyperv1.Valkey) ([]hyperv1.ValkeyUser, error) {
	list := &hyperv1.ValkeyUserList{}
	if err := c.List(ctx, list, client.InNamespace(valkey.Namespace)); err != nil {
		return nil, fmt.Errorf("listing the ValkeyUsers: %w", err)
	}
	out := make([]hyperv1.ValkeyUser, 0, len(list.Items))
	for _, u := range list.Items {
		if u.Spec.ValkeyRef.Name == valkey.Name && u.DeletionTimestamp == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// hasValkeyUsers reports whether the Valkey has ValkeyUsers, and so needs
// its pods to start with the ACL file.
func (r *ValkeyReconciler) hasValkeyUsers(ctx context.Context, valkey *hyperv1.Valkey) (bool, error) {
	if !resources.InternalUsers(valkey) {
		return false, nil
	}
	users, err := valkeyUsersOf(ctx, r.Client, valkey)
	return len(users) > 0, err
}

// usernameOwners picks, for each username, the ValkeyUser that defines it:
// the oldest, then the first by name. The others conflict with it. They come
// sorted by username.
func usernameOwners(users []hyperv1.ValkeyUser) []*hyperv1.ValkeyUser {
	owners := map[string]*hyperv1.ValkeyUser{}
	for i := range users {
		u := &users[i]
		o, ok := owners[u.Username()]
		if !ok || olderUser(u, o) {
			owners[u.Username()] = u
		}
	}
	out := make([]*hyperv1.ValkeyUser, 0, len(owners))
	for _, o := range owners {
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b *hyperv1.ValkeyUser) int { return strings.Compare(a.Username(), b.Username()) })
	return out
}

func olderUser(a, b *hyperv1.ValkeyUser) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// userAccepted reports whether the Valkey accepted the user's current rules.
func userAccepted(u *hyperv1.ValkeyUser) bool {
	return u.Generation != 0 && u.Status.AcceptedGeneration == u.Generation
}

func userEnabled(u *hyperv1.ValkeyUser) bool {
	return u.Spec.Enabled == nil || *u.Spec.Enabled
}

// GeneratedUserSecretName is the Secret the operator generates the password
// of a ValkeyUser without spec.passwordSecret into.
func GeneratedUserSecretName(u *hyperv1.ValkeyUser) string {
	return u.Name + "-valkey-user"
}

// userPasswordRef is the Secret and key holding a user's password, and
// whether the operator generated it.
func userPasswordRef(u *hyperv1.ValkeyUser) (name, key string, generated bool) {
	if ps := u.Spec.PasswordSecret; ps != nil {
		key = ps.Key
		if key == "" {
			key = generatedPasswordKey
		}
		return ps.Name, key, false
	}
	return GeneratedUserSecretName(u), generatedPasswordKey, true
}

// userPassword reads a user's password, "" while there is none. A generated
// Secret counts only if the ValkeyUser controls it.
func userPassword(ctx context.Context, c client.Reader, u *hyperv1.ValkeyUser) (string, error) {
	name, key, generated := userPasswordRef(u)
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: u.Namespace, Name: name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return "", nil
		}
		return "", fmt.Errorf("reading the password of ValkeyUser %s: %w", u.Name, err)
	}
	if generated && !metav1.IsControlledBy(secret, u) {
		return "", nil
	}
	return string(secret.Data[key]), nil
}

// desiredACL is what users.acl holds of the Valkey's ValkeyUsers, given the
// auth.conf Secret as it is (nil for none).
func (r *ValkeyReconciler) desiredACL(ctx context.Context, valkey *hyperv1.Valkey, existing *corev1.Secret) (resources.ACL, error) {
	var current map[string]resources.ACLUser
	var rotations map[string]time.Time
	var owners map[string]string
	if existing != nil {
		current = resources.ParseACLFile(string(existing.Data[resources.ACLFileKey]))
		rotations = resources.UnmarshalRotations(existing.Data[resources.ACLRotationsKey])
		owners = resources.UnmarshalOwners(existing.Data[resources.ACLOwnersKey])
	}
	users, err := valkeyUsersOf(ctx, r.Client, valkey)
	if err != nil {
		return resources.ACL{}, err
	}
	now := aclNow()
	acl := resources.ACL{Rotations: map[string]time.Time{}, Owners: map[string]string{}}
	for _, u := range usernameOwners(users) {
		name := u.Username()
		was, had := current[name]
		if owners[name] != string(u.UID) {
			// Another ValkeyUser's line, one deleted since: its rules and
			// passwords are not this one's.
			was, had = resources.ACLUser{}, false
		}
		au := resources.ACLUser{Name: name}
		switch {
		case userAccepted(u):
			au.Enabled, au.Rules = userEnabled(u), resources.ValkeyUserRules(&u.Spec)
		case had:
			// Rules the Valkey hasn't accepted (yet) leave the user's rules
			// as they were. Turning it on or off can't break the file, and
			// doesn't wait for the check: a user is turned off at once, even
			// while the Valkey isn't ready or refuses its new rules.
			au.Enabled, au.Rules = userEnabled(u), was.Rules
		default:
			continue
		}
		password, err := userPassword(ctx, r.Client, u)
		if err != nil {
			return resources.ACL{}, err
		}
		var hash string
		switch {
		case password != "":
			hash = resources.PasswordHash(password)
		case len(was.Hashes) > 0:
			// The Secret went away: the user keeps its password.
			hash = was.Hashes[0]
		default:
			continue
		}
		var until time.Time
		au.Hashes, until = rotatePassword(hash, was.Hashes, rotations[name], durationOr(u.Spec.RotationGracePeriod, 5*time.Minute), now)
		if !until.IsZero() {
			acl.Rotations[name] = until
		}
		acl.Owners[name] = string(u.UID)
		acl.Users = append(acl.Users, au)
	}
	return acl, nil
}

// rotatePassword is the password hashes a user has, given its current one
// and those it had: a new password keeps the previous ones for grace. It
// returns until when they are kept, zero once they are not.
func rotatePassword(hash string, had []string, until time.Time, grace time.Duration, now time.Time) ([]string, time.Time) {
	switch {
	case len(had) == 0 || grace <= 0:
		return []string{hash}, time.Time{}
	case had[0] != hash:
		out := []string{hash}
		for _, h := range had {
			if h != hash && len(out) <= maxPreviousPasswords {
				out = append(out, h)
			}
		}
		return out, now.Add(grace)
	case len(had) > 1 && now.Before(until):
		return had, until
	default:
		return []string{hash}, time.Time{}
	}
}

// valkeyUserRendered lets through the changes of a ValkeyUser that change
// the ACL file: its spec, the generation the Valkey accepted, and its
// deletion.
var valkeyUserRendered = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*hyperv1.ValkeyUser)
		n, ok2 := e.ObjectNew.(*hyperv1.ValkeyUser)
		if !ok1 || !ok2 {
			return false
		}
		return o.Generation != n.Generation || o.Status.AcceptedGeneration != n.Status.AcceptedGeneration ||
			(o.DeletionTimestamp == nil) != (n.DeletionTimestamp == nil)
	},
}

// aclNodeState is where one node is with the ACL file.
type aclNodeState int

const (
	// aclLoaded: the node runs the file's revision.
	aclLoaded aclNodeState = iota
	// aclNoFile: the node started without the ACL file, from an auth.conf
	// from before it.
	aclNoFile
	// aclStale: the node loaded its copy of the file, which the kubelet
	// hasn't refreshed yet.
	aclStale
)

// aclPhase has every node run the ACL file the operator last wrote: a node
// that doesn't list the file's revision user loads it.
func (r *ValkeyReconciler) aclPhase(ctx context.Context, s *scope) (ctrl.Result, error) {
	valkey := s.valkey
	st, err := r.readAuthConf(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !resources.InternalUsers(valkey) || st.aclRevision == "" {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, UsersAppliedCondition)
		valkey.Status.ACLRevision = ""
		return ctrl.Result{}, nil
	}
	users, err := r.hasValkeyUsers(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	pods, err := r.valkeyPods(ctx, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	// While a rotation runs, a node that loads a stale copy loses the new
	// password it was given live (see passwordrotation.go), and gets it back.
	heal := ""
	if st.previous != "" {
		heal = st.password
	}
	var waiting, failed []string
	for _, pod := range pods {
		if pod.Status.PodIP == "" {
			waiting = append(waiting, pod.Name+" has no IP yet")
			continue
		}
		vc, err := r.getClient(ctx, valkey, net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(resources.ValkeyPort)))
		if err != nil {
			waiting = append(waiting, fmt.Sprintf("%s: %v", pod.Name, err))
			continue
		}
		state, err := syncACL(ctx, vc, st.aclRevision, heal)
		switch {
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", pod.Name, err))
		case state == aclStale:
			waiting = append(waiting, pod.Name+" has an older copy of the ACL file")
		case state == aclNoFile && users:
			waiting = append(waiting, pod.Name+" restarts with the ACL file")
		}
	}
	slices.Sort(failed)
	switch {
	case len(failed) > 0:
		msg := "loading the ACL file: " + strings.Join(failed, "; ")
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "UsersFailed", "LoadACL", "%s", msg)
		setUsersCondition(valkey, users, metav1.ConditionFalse, "LoadFailed", msg)
		return ctrl.Result{RequeueAfter: aclRetry}, nil
	case len(waiting) > 0:
		log.FromContext(ctx).V(1).Info("waiting for the nodes to load the ACL file", "waiting", waiting)
		setUsersCondition(valkey, users, metav1.ConditionFalse, "WaitingForNodes", strings.Join(waiting, "; "))
		return ctrl.Result{RequeueAfter: aclWait}, nil
	}
	if valkey.Status.ACLRevision != st.aclRevision {
		log.FromContext(ctx).Info("every node runs the ACL file", "revision", st.aclRevision)
	}
	valkey.Status.ACLRevision = st.aclRevision
	setUsersCondition(valkey, users, metav1.ConditionTrue, "Loaded",
		fmt.Sprintf("ACL file %s loaded on %d nodes", st.aclRevision, len(pods)))
	var result ctrl.Result
	for _, until := range st.aclRotations {
		// Then the previous passwords are dropped.
		result = soonest(result, ctrl.Result{RequeueAfter: max(time.Until(until), time.Second)})
	}
	return result, nil
}

// syncACL has one node run the ACL file of revision rev, loading it if it
// doesn't. With heal set, a node that loaded an older copy is given that
// password for the default user again.
func syncACL(ctx context.Context, vc valkeyClient.Client, rev, heal string) (aclNodeState, error) {
	if has, err := runsACLRevision(ctx, vc, rev); err != nil || has {
		return aclLoaded, err
	}
	file, err := vc.Do(ctx, vc.B().ConfigGet().Parameter("aclfile").Build()).AsStrMap()
	if err != nil {
		return aclLoaded, fmt.Errorf("CONFIG GET aclfile: %w", err)
	}
	if file["aclfile"] == "" {
		return aclNoFile, nil
	}
	if err := vc.Do(ctx, vc.B().AclLoad().Build()).Error(); err != nil {
		return aclLoaded, fmt.Errorf("ACL LOAD: %w", err)
	}
	if has, err := runsACLRevision(ctx, vc, rev); err != nil || has {
		return aclLoaded, err
	}
	if heal != "" {
		if err := vc.Do(ctx, vc.B().AclSetuser().Username("default").Rule(">"+heal).Build()).Error(); err != nil {
			return aclStale, fmt.Errorf("giving the default user its new password back: %w", err)
		}
	}
	return aclStale, nil
}

// runsACLRevision reports whether a node lists the revision user of rev.
func runsACLRevision(ctx context.Context, vc valkeyClient.Client, rev string) (bool, error) {
	users, err := vc.Do(ctx, vc.B().AclUsers().Build()).AsStrSlice()
	if err != nil {
		return false, fmt.Errorf("ACL USERS: %w", err)
	}
	return slices.Contains(users, resources.ACLRevisionUserPrefix+rev), nil
}

// setUsersCondition sets UsersApplied on a Valkey with ValkeyUsers, and
// removes it from one without.
func setUsersCondition(valkey *hyperv1.Valkey, users bool, status metav1.ConditionStatus, reason, message string) {
	if !users {
		meta.RemoveStatusCondition(&valkey.Status.Conditions, UsersAppliedCondition)
		return
	}
	meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type:               UsersAppliedCondition,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: valkey.Generation,
	})
}
