package controller

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// servicePasswordIndex indexes Valkeys by the Secret spec.servicePassword
// names.
const servicePasswordIndex = "spec.servicePassword.name"

// watchServicePasswords reconciles a Valkey when the user's own password
// Secret (spec.servicePassword) changes.
//
// The pods read the password from the <name>.auth-conf copy, which only a
// reconcile refreshes. Without this, a pod that restarts after the user
// rotates the password comes back with the old one, while the operator,
// which reads the user's Secret, dials it with the new one.
//
// The manager's Secret informer only lists the operator's own (labelled)
// Secrets, and the user's carries no such label. So this watch has its own
// cache of every Secret's metadata, cut down to what names it (see
// stripSecretMetadata). A metadata watch still sees every change, because
// each one moves the resourceVersion.
func watchServicePasswords(b *builder.Builder, mgr ctrl.Manager, namespaces []string) (*builder.Builder, error) {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &hyperv1.Valkey{}, servicePasswordIndex,
		func(o client.Object) []string {
			v, ok := o.(*hyperv1.Valkey)
			if !ok || v.Spec.ServicePassword == nil || v.Spec.ServicePassword.Name == "" {
				return nil
			}
			return []string{v.Spec.ServicePassword.Name}
		}); err != nil {
		return nil, fmt.Errorf("indexing Valkeys by spec.servicePassword: %w", err)
	}
	secrets, err := cache.New(mgr.GetConfig(), cache.Options{
		HTTPClient:       mgr.GetHTTPClient(),
		Scheme:           mgr.GetScheme(),
		Mapper:           mgr.GetRESTMapper(),
		DefaultTransform: stripSecretMetadata,
		// Nil outside a namespace-scoped operator: every namespace.
		DefaultNamespaces: CacheNamespaces(namespaces),
	})
	if err != nil {
		return nil, fmt.Errorf("creating the password Secret cache: %w", err)
	}
	if err := mgr.Add(secrets); err != nil {
		return nil, fmt.Errorf("adding the password Secret cache: %w", err)
	}
	c := mgr.GetClient()
	secret := &metav1.PartialObjectMetadata{}
	secret.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	return b.WatchesRawSource(source.Kind(secrets, secret,
		handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, s *metav1.PartialObjectMetadata) []reconcile.Request {
			return valkeysUsingPassword(ctx, c, s)
		}),
		predicate.TypedResourceVersionChangedPredicate[*metav1.PartialObjectMetadata]{},
	)), nil
}

// valkeysUsingPassword is a reconcile request for each Valkey whose
// spec.servicePassword names the Secret s, or one of whose ValkeyUsers keeps
// its password in s.
func valkeysUsingPassword(ctx context.Context, c client.Reader, s client.Object) []reconcile.Request {
	valkeys := &hyperv1.ValkeyList{}
	if err := c.List(ctx, valkeys, client.InNamespace(s.GetNamespace()),
		client.MatchingFields{servicePasswordIndex: s.GetName()}); err != nil {
		log.FromContext(ctx).Error(err, "listing the Valkeys that use a password Secret",
			"Secret", klog.KObj(s))
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(valkeys.Items))
	for i := range valkeys.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&valkeys.Items[i])})
	}
	users := &hyperv1.ValkeyUserList{}
	if err := c.List(ctx, users, client.InNamespace(s.GetNamespace())); err != nil {
		log.FromContext(ctx).Error(err, "listing the ValkeyUsers that use a password Secret",
			"Secret", klog.KObj(s))
		return reqs
	}
	for i := range users.Items {
		u := &users.Items[i]
		if name, _, _ := userPasswordRef(u); name != s.GetName() {
			continue
		}
		req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: u.Namespace, Name: u.Spec.ValkeyRef.Name}}
		if !slices.Contains(reqs, req) {
			reqs = append(reqs, req)
		}
	}
	return reqs
}

// stripSecretMetadata keeps only what the password watch reads (the name,
// the namespace and the resourceVersion) of each Secret in its cache. The
// rest can be large, and can hold the Secret itself: kubectl apply's
// last-applied-configuration annotation is the whole Secret, data and all.
func stripSecretMetadata(in any) (any, error) {
	if obj, err := meta.Accessor(in); err == nil {
		obj.SetAnnotations(nil)
		obj.SetLabels(nil)
		obj.SetManagedFields(nil)
		obj.SetOwnerReferences(nil)
		obj.SetFinalizers(nil)
	}
	return in, nil
}
