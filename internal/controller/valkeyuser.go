/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"time"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// valkeyUserFinalizer keeps a ValkeyUser until no node runs its user.
const valkeyUserFinalizer = "hyperspike.io/valkey-user"

// Reasons of the ValkeyUser conditions.
const (
	reasonUserLoaded       = "Loaded"
	reasonUserApplying     = "Applying"
	reasonUserDeleting     = "Deleting"
	reasonUserUnsupported  = "Unsupported"
	reasonUserConflict     = "Conflict"
	reasonUserInvalidRules = "InvalidRules"
	reasonUserRulesValid   = "RulesAccepted"
	reasonUserWaiting      = "WaitingForValkey"
	reasonSecretFound      = "Found"
	reasonSecretGenerated  = "Generated"
	reasonSecretMissing    = "SecretMissing"
	reasonSecretConflict   = "SecretConflict"
)

const (
	// userReadyRecheck is how often a Ready user is looked at again: a
	// change to its password Secret that leaves the ACL file as it was is
	// not otherwise noticed.
	userReadyRecheck = 10 * time.Minute
	// userPendingRecheck is how soon a user that isn't Ready is looked at
	// again, apart from the events that wake it.
	userPendingRecheck = 30 * time.Second
	// userDeletingRecheck is how soon a user being deleted is looked at
	// again.
	userDeletingRecheck = 5 * time.Second
	// generatedPasswordLength is the length of a generated password.
	generatedPasswordLength = 32
)

// ValkeyUserReconciler reconciles a ValkeyUser: it generates the password
// Secret, checks the user's rules against the Valkey, and reports whether
// every node runs the user. The Valkey's own reconcile writes the user into
// the ACL file and has the nodes load it (see acl.go).
type ValkeyUserReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder

	// checkRules replaces checkUserRules in tests.
	checkRules func(ctx context.Context, valkey *hyperv1.Valkey, rules []string) error
}

// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyusers,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyusers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hyperspike.io,resources=valkeyusers/finalizers,verbs=update

// Reconcile brings a ValkeyUser's Secret and status to where its Valkey is.
func (r *ValkeyUserReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	u := &hyperv1.ValkeyUser{}
	if err := r.Get(ctx, req.NamespacedName, u); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	valkey := &hyperv1.Valkey{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: u.Namespace, Name: u.Spec.ValkeyRef.Name}, valkey); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		valkey = nil
	}
	if u.DeletionTimestamp != nil {
		return r.finalize(ctx, u, valkey)
	}
	if controllerutil.AddFinalizer(u, valkeyUserFinalizer) {
		if err := r.Update(ctx, u); err != nil {
			return ctrl.Result{}, err
		}
	}

	orig := u.DeepCopy()
	result, err := r.reconcileUser(ctx, u, valkey)
	u.Status.ObservedGeneration = u.Generation
	u.Status.Username = u.Username()
	if !equality.Semantic.DeepEqual(orig.Status, u.Status) {
		if perr := r.Status().Patch(ctx, u, client.MergeFrom(orig)); perr != nil {
			return ctrl.Result{}, errors.Join(err, fmt.Errorf("updating the status: %w", perr))
		}
	}
	return result, err
}

// reconcileUser sets the user's conditions.
func (r *ValkeyUserReconciler) reconcileUser(ctx context.Context, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey) (ctrl.Result, error) {
	pending := ctrl.Result{RequeueAfter: userPendingRecheck}
	if valkey == nil {
		r.setReady(u, metav1.ConditionFalse, reasonUserWaiting, fmt.Sprintf("Valkey %s not found", u.Spec.ValkeyRef.Name))
		return pending, nil
	}
	if !resources.InternalUsers(valkey) {
		why := "it allows anonymous access"
		if !valkey.Spec.AnonymousAuth {
			why = "it is a member of a ValkeyGlobal"
		}
		r.setReady(u, metav1.ConditionFalse, reasonUserUnsupported,
			fmt.Sprintf("Valkey %s has no ACL users: %s", valkey.Name, why))
		return ctrl.Result{}, nil
	}

	users, err := valkeyUsersOf(ctx, r.Client, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	for _, o := range usernameOwners(users) {
		if o.Username() == u.Username() && o.UID != u.UID {
			r.setReady(u, metav1.ConditionFalse, reasonUserConflict,
				fmt.Sprintf("ValkeyUser %s defines user %s already", o.Name, u.Username()))
			return pending, nil
		}
	}

	password, err := r.reconcileSecret(ctx, u, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	result := pending
	if !userAccepted(u) {
		result = r.acceptRules(ctx, u, valkey)
	}
	switch {
	case password == "":
		r.setReady(u, metav1.ConditionFalse, reasonSecretMissing, "the user has no password")
		return pending, nil
	case !userAccepted(u):
		accepted := meta.FindStatusCondition(u.Status.Conditions, hyperv1.ValkeyUserAccepted)
		reason, msg := reasonUserWaiting, "waiting for the Valkey to accept the user's rules"
		if accepted != nil && accepted.Reason == reasonUserInvalidRules {
			reason, msg = reasonUserInvalidRules, "the Valkey refused the user's rules; the nodes keep the rules it last accepted"
		}
		r.setReady(u, metav1.ConditionFalse, reason, msg)
		return result, nil
	}

	loaded, why, err := userLoaded(ctx, r.Client, u, valkey, password)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !loaded {
		r.setReady(u, metav1.ConditionFalse, reasonUserApplying, why)
		return pending, nil
	}
	r.setReady(u, metav1.ConditionTrue, reasonUserLoaded, "every node runs the user")
	return ctrl.Result{RequeueAfter: userReadyRecheck}, nil
}

// userLoaded reports whether every node of the Valkey runs the user as its
// spec and password have it, and if not, why.
func userLoaded(ctx context.Context, c client.Reader, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey, password string) (bool, string, error) {
	secret, err := controlledAuthConf(ctx, c, valkey)
	if err != nil || secret == nil {
		return false, "the Valkey has no ACL file yet", err
	}
	line, ok := resources.ParseACLFile(string(secret.Data[resources.ACLFileKey]))[u.Username()]
	switch {
	case !ok, line.Enabled != userEnabled(u), !slices.Equal(line.Rules, resources.ValkeyUserRules(&u.Spec)),
		len(line.Hashes) == 0, line.Hashes[0] != resources.PasswordHash(password):
		return false, "waiting for the Valkey to write the user into its ACL file", nil
	case valkey.Status.ACLRevision != secret.Annotations[resources.ACLRevisionAnnotation]:
		return false, "waiting for every node to load the ACL file", nil
	}
	return true, "", nil
}

// controlledAuthConf reads the Valkey's auth.conf Secret, nil when there is none
// it controls.
func controlledAuthConf(ctx context.Context, c client.Reader, valkey *hyperv1.Valkey) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := c.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: resources.AuthConfSecretName(valkey)}, secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !metav1.IsControlledBy(secret, valkey) {
		return nil, nil
	}
	return secret, nil
}

// acceptRules checks the user's current rules against the Valkey, records
// the generation it accepts, and sets Accepted. It returns when to try again.
func (r *ValkeyUserReconciler) acceptRules(ctx context.Context, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey) ctrl.Result {
	if paused(valkey) || !valkey.Status.Ready {
		r.setAccepted(u, metav1.ConditionFalse, reasonUserWaiting, fmt.Sprintf("waiting for Valkey %s to be ready", valkey.Name))
		return ctrl.Result{RequeueAfter: userPendingRecheck}
	}
	check := r.checkRules
	if check == nil {
		check = r.checkUserRules
	}
	err := check(ctx, valkey, resources.ValkeyUserRules(&u.Spec))
	var refused *rulesRefusedError
	switch {
	case errors.As(err, &refused):
		r.setAccepted(u, metav1.ConditionFalse, reasonUserInvalidRules, refused.Error())
		r.Recorder.Eventf(u, nil, corev1.EventTypeWarning, reasonUserInvalidRules, "CheckRules", "%s", refused.Error())
		// A new Valkey version or module may know the command; a new spec
		// is checked at once.
		return ctrl.Result{RequeueAfter: userReadyRecheck}
	case err != nil:
		log.FromContext(ctx).V(1).Info("can't check the user's rules yet", "error", err.Error())
		r.setAccepted(u, metav1.ConditionFalse, reasonUserWaiting, fmt.Sprintf("checking the rules on Valkey %s: %v", valkey.Name, err))
		return ctrl.Result{RequeueAfter: userPendingRecheck}
	}
	u.Status.AcceptedGeneration = u.Generation
	r.setAccepted(u, metav1.ConditionTrue, reasonUserRulesValid, "the Valkey accepts the user's rules")
	return ctrl.Result{RequeueAfter: userPendingRecheck}
}

// rulesRefusedError is a refusal of a user's rules by the server.
type rulesRefusedError struct{ msg string }

func (e *rulesRefusedError) Error() string { return e.msg }

// checkUserRules has a node of the Valkey try the rules on a throwaway user
// that is off, and deletes it again. The next ACL LOAD removes it in any
// case. A server error is a rulesRefusedError.
func (r *ValkeyUserReconciler) checkUserRules(ctx context.Context, valkey *hyperv1.Valkey, rules []string) error {
	opt, err := (&ValkeyReconciler{Client: r.Client}).clientOption(ctx, valkey)
	if err != nil {
		return err
	}
	opt.InitAddress = []string{net.JoinHostPort(fmt.Sprintf("%s.%s.svc", valkey.Name, valkey.Namespace), strconv.Itoa(resources.ValkeyPort))}
	opt.ForceSingleClient = true
	opt.DisableCache = true
	vc, err := valkeyClient.NewClient(opt)
	if err != nil {
		return err
	}
	defer vc.Close()
	return tryUserRules(ctx, vc, rules)
}

// tryUserRules defines the rules on a throwaway user that stays off, then
// deletes it.
func tryUserRules(ctx context.Context, vc valkeyClient.Client, rules []string) error {
	suffix, err := randString(12)
	if err != nil {
		return err
	}
	name := "_check-" + suffix
	args := append(append([]string{"reset"}, rules...), "off", "resetpass")
	err = vc.Do(ctx, vc.B().AclSetuser().Username(name).Rule(args...).Build()).Error()
	if derr := vc.Do(ctx, vc.B().AclDeluser().Username(name).Build()).Error(); derr != nil && err == nil {
		log.FromContext(ctx).V(1).Info("deleting the throwaway user", "user", name, "error", derr.Error())
	}
	if verr, ok := valkeyClient.IsValkeyErr(err); ok {
		return &rulesRefusedError{msg: verr.Error()}
	}
	return err
}

// reconcileSecret returns the user's password, generating it into the
// user's own Secret when the spec names none, and sets SecretReady.
func (r *ValkeyUserReconciler) reconcileSecret(ctx context.Context, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey) (string, error) {
	name, key, generated := userPasswordRef(u)
	u.Status.SecretName = name
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: u.Namespace, Name: name}, secret)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	found := err == nil
	if !generated {
		password := ""
		if found {
			password = string(secret.Data[key])
		}
		if password == "" {
			r.setSecretReady(u, metav1.ConditionFalse, reasonSecretMissing, fmt.Sprintf("Secret %s has no key %s", name, key))
			return "", nil
		}
		r.setSecretReady(u, metav1.ConditionTrue, reasonSecretFound, fmt.Sprintf("Secret %s holds the password", name))
		return password, nil
	}
	if found && !metav1.IsControlledBy(secret, u) {
		r.setSecretReady(u, metav1.ConditionFalse, reasonSecretConflict,
			fmt.Sprintf("Secret %s exists and is not controlled by this ValkeyUser", name))
		return "", nil
	}
	password := ""
	if found {
		password = string(secret.Data[key])
	}
	if password == "" {
		if password, err = randString(generatedPasswordLength); err != nil {
			return "", err
		}
	}
	desired := generatedUserSecret(u, valkey, name, password)
	if err := controllerutil.SetControllerReference(u, desired, r.Scheme); err != nil {
		return "", err
	}
	switch {
	case !found:
		if err := r.Create(ctx, desired); err != nil {
			return "", fmt.Errorf("creating Secret %s: %w", name, err)
		}
	case !equality.Semantic.DeepEqual(secret.Data, desired.Data) || !equality.Semantic.DeepEqual(secret.Labels, desired.Labels):
		secret.Data, secret.Labels = desired.Data, desired.Labels
		if err := r.Update(ctx, secret); err != nil {
			return "", fmt.Errorf("updating Secret %s: %w", name, err)
		}
	}
	r.setSecretReady(u, metav1.ConditionTrue, reasonSecretGenerated, fmt.Sprintf("Secret %s holds the generated password", name))
	return password, nil
}

// generatedUserSecret is the Secret holding a generated password, with what
// a client needs to connect next to it.
func generatedUserSecret(u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey, name, password string) *corev1.Secret {
	host := fmt.Sprintf("%s.%s.svc", valkey.Name, valkey.Namespace)
	port := strconv.Itoa(resources.ValkeyPort)
	scheme := "redis"
	if valkey.Spec.TLS {
		scheme = "rediss"
	}
	uri := url.URL{Scheme: scheme, User: url.UserPassword(u.Username(), password), Host: net.JoinHostPort(host, port)}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: u.Namespace,
			Labels:    resources.Labels(valkey),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"username":           []byte(u.Username()),
			generatedPasswordKey: []byte(password),
			"host":               []byte(host),
			"port":               []byte(port),
			"uri":                []byte(uri.String()),
		},
	}
}

// finalize releases a ValkeyUser once no node runs its user any more.
func (r *ValkeyUserReconciler) finalize(ctx context.Context, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(u, valkeyUserFinalizer) {
		return ctrl.Result{}, nil
	}
	gone, why, err := r.userGone(ctx, u, valkey)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !gone {
		orig := u.DeepCopy()
		r.setReady(u, metav1.ConditionFalse, reasonUserDeleting, why)
		if !equality.Semantic.DeepEqual(orig.Status, u.Status) {
			if err := r.Status().Patch(ctx, u, client.MergeFrom(orig)); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{RequeueAfter: userDeletingRecheck}, nil
	}
	controllerutil.RemoveFinalizer(u, valkeyUserFinalizer)
	return ctrl.Result{}, r.Update(ctx, u)
}

// userGone reports whether no node runs the user any more, and if not, why.
// A line of the file another ValkeyUser now owns (one with the same
// username) is not this one's: it has neither its password nor its rules.
func (r *ValkeyUserReconciler) userGone(ctx context.Context, u *hyperv1.ValkeyUser, valkey *hyperv1.Valkey) (bool, string, error) {
	if valkey == nil || valkey.DeletionTimestamp != nil || !resources.InternalUsers(valkey) {
		return true, "", nil
	}
	// No pod runs, and the reconcile that wakes the Valkey rewrites the ACL
	// file before it starts any.
	if meta.IsStatusConditionTrue(valkey.Status.Conditions, ConditionHibernated) {
		return true, "", nil
	}
	secret, err := controlledAuthConf(ctx, r.Client, valkey)
	if err != nil || secret == nil {
		return secret == nil && err == nil, "", err
	}
	owners := resources.UnmarshalOwners(secret.Data[resources.ACLOwnersKey])
	if _, ok := resources.ParseACLFile(string(secret.Data[resources.ACLFileKey]))[u.Username()]; ok &&
		owners[u.Username()] == string(u.UID) {
		if paused(valkey) {
			return false, fmt.Sprintf("Valkey %s is paused: the user is removed once it is resumed", valkey.Name), nil
		}
		return false, "waiting for the Valkey to remove the user from its ACL file", nil
	}
	if valkey.Status.ACLRevision != secret.Annotations[resources.ACLRevisionAnnotation] {
		return false, "waiting for every node to load the ACL file without the user", nil
	}
	return true, "", nil
}

func (r *ValkeyUserReconciler) setReady(u *hyperv1.ValkeyUser, status metav1.ConditionStatus, reason, message string) {
	setUserCondition(u, hyperv1.ValkeyUserReady, status, reason, message)
}

func (r *ValkeyUserReconciler) setAccepted(u *hyperv1.ValkeyUser, status metav1.ConditionStatus, reason, message string) {
	setUserCondition(u, hyperv1.ValkeyUserAccepted, status, reason, message)
}

func (r *ValkeyUserReconciler) setSecretReady(u *hyperv1.ValkeyUser, status metav1.ConditionStatus, reason, message string) {
	setUserCondition(u, hyperv1.ValkeyUserSecretReady, status, reason, message)
}

func setUserCondition(u *hyperv1.ValkeyUser, t string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&u.Status.Conditions, metav1.Condition{
		Type: t, Status: status, Reason: reason, Message: message, ObservedGeneration: u.Generation,
	})
}

// usersOfValkey is a reconcile request for each ValkeyUser of a Valkey.
func usersOfValkey(c client.Reader) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		list := &hyperv1.ValkeyUserList{}
		if err := c.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
			log.FromContext(ctx).Error(err, "listing the ValkeyUsers of a Valkey")
			return nil
		}
		var reqs []reconcile.Request
		for _, u := range list.Items {
			if u.Spec.ValkeyRef.Name == obj.GetName() {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&u)})
			}
		}
		return reqs
	}
}

// valkeyUserChanged lets through what a ValkeyUser's reconcile acts on: its
// spec, and its deletion.
var valkeyUserChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
			(e.ObjectOld.GetDeletionTimestamp() == nil) != (e.ObjectNew.GetDeletionTimestamp() == nil)
	},
}

// valkeyUsersMoved lets through the changes of a Valkey its users look at:
// its spec, its ACL file revision, readiness, and hibernation.
var valkeyUsersMoved = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*hyperv1.Valkey)
		n, ok2 := e.ObjectNew.(*hyperv1.Valkey)
		if !ok1 || !ok2 {
			return false
		}
		return o.Generation != n.Generation || o.Status.ACLRevision != n.Status.ACLRevision ||
			o.Status.Ready != n.Status.Ready || (o.DeletionTimestamp == nil) != (n.DeletionTimestamp == nil) ||
			meta.IsStatusConditionTrue(o.Status.Conditions, ConditionHibernated) !=
				meta.IsStatusConditionTrue(n.Status.Conditions, ConditionHibernated)
	},
}

// SetupWithManager sets up the controller with the Manager.
func (r *ValkeyUserReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&hyperv1.ValkeyUser{}, builder.WithPredicates(valkeyUserChanged)).
		Owns(&corev1.Secret{}, builder.OnlyMetadata).
		Watches(&hyperv1.Valkey{}, handler.EnqueueRequestsFromMapFunc(usersOfValkey(mgr.GetClient())),
			builder.WithPredicates(valkeyUsersMoved)).
		Complete(r)
}
