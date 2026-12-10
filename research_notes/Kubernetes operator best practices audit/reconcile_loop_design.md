# Reconcile Loop Design for controller-runtime / kubebuilder Operators (as of Dec 2026)

Version context: the latest controller-runtime release is **v0.25.3** (16 Nov 2026, k8s.io v1.37). Releases in scope: v0.21 (May 2025), v0.22 (Aug 2025, k8s 1.34), v0.23 (Jan 2026, k8s 1.35), v0.24 (Apr 2026, k8s 1.36), v0.25 (Sep 2026, k8s 1.37). The release pages show day and month but not the year. The years are inferred from the k8s.io bump sequence and the pkg.go.dev publish date of v0.25.3 (Nov 15, 2026). — [controller-runtime releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases); [p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2); [pkg.go.dev reconcile v0.25.3](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile)

## Level-triggered reconciliation, idempotency, stale cache, observedGeneration

### Takeaway
Reconcile must be level-based and idempotent: read the current state, compute the desired state, and converge, without branching on the event type. The informer cache can lag your own writes. Until 2026 the only defence was idempotent logic plus optimistic concurrency. controller-runtime v0.25 adds an experimental read-your-writes option, and k8s 1.36 shipped the same idea in kube-controller-manager.

### Cited Findings
- API conventions: "the system's behavior is *level-based* rather than *edge-based*"; "The system will drive toward the most recent `spec` regardless of previous versions of that stanza", which "enables robust behavior in the presence of missed intermediate state changes." — [K8s API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)
- controller-runtime Reconciler doc: "Reconciliation is level-based, meaning action isn't driven off changes in individual Events". — [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile)
- Kubebuilder good practices: reconcile should be idempotent ("Developing idempotent solutions allows the reconciler to correctly respond to generic or unexpected events"). Do not write logic that branches on create/update/delete; that "breaks the recommendation of operator pattern" and can leave resources stuck. — [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)
- Conditions carry `observedGeneration`, which "represents the .metadata.generation that the condition was set based upon." — [API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)
- **Stale cache, k8s v1.36 (Apr 2026):** kube-controller-manager now checks "the latest resource version of the cache before taking action. If the latest resource version of the cache is lower than what the controller has written to the API server for the object it is trying to reconcile, the controller will not take action." This is on by default for the DaemonSet, StatefulSet, ReplicaSet and Job controllers, behind `StaleControllerConsistency<Type>` gates. It is built on client-go `AtomicFIFO` and `Store.LastStoreSyncResourceVersion()`. client-go exposes a `ConsistencyStore` (`WroteAt`, `EnsureReady`, `Clear`) that third-party controllers can adopt. Alpha metrics: `stale_sync_skips_total` and `store_resource_version` per informer. The article says "We are also working with controller-runtime to enable this set of semantics for all controllers built with controller-runtime." — [K8s blog, v1.36 staleness mitigation](https://kubernetes.io/blog/2026/04/28/kubernetes-v1-36-staleness-mitigation-for-controllers/)
- **controller-runtime v0.25.0 (Sep 2026):** highlight is experimental `ReadYourWritesConsistency`, enabled with `Client.EnableReadYourWritesConsistency`. The docs describe it as "controls if read requests against the cache will block until the cache observed all write requests" and mark it "an experimental feature, a form of this will be kept." v0.25.1 fixed a subresource-create resourceVersion parse bug in this mode. v0.25.2 added a metric for the wait duration and documented that **ReadYourWrite doesn't work correctly with more than one namespace**. — [releases](https://github.com/kubernetes-sigs/controller-runtime/releases); [pkg.go.dev client](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client)
- Community advice (secondary source): re-read the object at the top of every reconcile. For conflict-retry paths an uncached `APIReader` can help, because a stale cached object can keep retrying with an old resourceVersion. — [golinuxcloud reconcile loop explosions](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/)
- Cluster API tuning: "it is always better to deal with stale reads/memory consumption than disabling caching." — [CAPI tuning controllers](https://cluster-api.sigs.k8s.io/developer/core/tuning)

### Inferences
- Audit checks:
  - (a) Reconcile starts with `r.Get(ctx, req.NamespacedName, obj)` and `client.IgnoreNotFound`.
  - (b) There is no in-memory state keyed on "what I did last time" that skips steps.
  - (c) Creates are safe to repeat: an `AlreadyExists` error is tolerated, or the create goes through SSA, or names are deterministic.
  - (d) `status.observedGeneration` and per-condition `ObservedGeneration` are set from `obj.Generation` when status is written.
  - (e) Child objects use deterministic names, so a stale cache cannot produce duplicate creates such as `generateName` pods.
- `EnableReadYourWritesConsistency` is experimental and broken for multi-namespace caches as of v0.25.2. Adopt it only after testing. Deterministic names plus `AlreadyExists` handling remain the baseline defence.

### Gaps
- I could not confirm whether controller-runtime plans to make read-your-writes the default, or when.
- I did not fetch the exact field name and type signature of `EnableReadYourWritesConsistency`. The release notes say "Client.EnableReadYourWritesConsistency". The pkg docs list it under CacheOptions.

## Status design: conditions, status subresource, conflicts, hot loops

### Takeaway
Use `[]metav1.Condition` (a map keyed by `type`, `Reason` required, `ObservedGeneration` set) behind a `/status` subresource. Add a summary condition (`Ready` or `Available`) and do not use a `phase` enum in new APIs. Write status once per reconcile and only when it changed, using a patch or SSA on the status subresource rather than a full Update. Filter your own status writes out of the primary watch.

### Cited Findings
- "A `/status` subresource MUST be provided to enable system components to update statuses of resources they manage." "The PUT and POST verbs on objects MUST ignore the `status` values." Status fields "should be the most recent observations of actual state." — [API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)
- Conditions rules from the same document:
  - `Reason` is required.
  - Controllers "should apply their conditions to a resource the first time they visit the resource".
  - "The absence of a condition should be interpreted the same as `Unknown`".
  - Conditions "should be treated as a map with a key of `type`".
  - Types are PascalCase, describe the current observed state, and short names are preferred ("Ready" over "MyResourceReady").
  - "neither positive nor negative polarity can be recommended as a general rule".
  - A top-level summary condition is recommended; `Ready` or `Succeeded` may be used.
  - "The pattern of using `phase` is deprecated. Newer API types should use conditions instead."
  
  — [API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)
- Cluster API v1beta2 status redesign, a reference design from a mature project:
  - It drops its custom Condition type for `metav1.Conditions` and drops `Severity`.
  - Standard types are `Available`, `Ready` (Machines), `UpToDate`, `Paused`, `Deleting`, `ScalingUp`, `ScalingDown` and `RollingOut`, with parent conditions summarising child ones.
  - It standardises the `ReadyReplicas`, `AvailableReplicas` and `UpToDateReplicas` counters.
  - It removes `FailureReason` and `FailureMessage`: "terminal failures" should be surfaced using conditions.
  - It deliberately **keeps** `phase` because "existing `phase` fields provide valuable information to users", which is a pragmatic divergence from the API conventions.
  
  v1beta1 removal is planned around April 2027. — [CAPI improve-status proposal](https://github.com/kubernetes-sigs/cluster-api/blob/main/docs/proposals/20240916-improve-status-in-CAPI-resources.md)
- Kubebuilder recommends status conditions per the API conventions and points to the Deploy Image plugin as a scaffolded example. — [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)
- CAPI uses its patch helper in a deferred call to "make a single write at the end of the reconcile loop" and only when there are actual changes. — [CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning)
- Status-write hot loop: reconcile, then status patch, then a watch update, then reconcile again. The usual fix is `GenerationChangedPredicate` on `For()`, which works only with a proper status subresource so status writes don't bump `metadata.generation`. Over-filtering creates a "silent operator" that misses legitimate changes. — [golinuxcloud](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/); [dev.to controller staleness](https://dev.to/pvgomes/controller-staleness-is-the-hidden-tax-of-platform-automation-45e)
- Optimistic locking with patches: `MergeFromWithOptimisticLock` / `MergeFromOptions.OptimisticLock` "includes `metadata.resourceVersion` into the final patch data", so the patch fails with a Conflict if the object changed. — [pkg.go.dev client](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client)
- Status can be applied with SSA: `r.SubResource("status").Apply(ctx, applyCfg, client.FieldOwner("application-controller"), client.ForceOwnership)`. — [Kubebuilder SSA reference](https://book.kubebuilder.io/reference/server-side-apply)

### Inferences
- Recommended order in code:
  1. Snapshot the object (`base := obj.DeepCopy()`).
  2. Mutate conditions with `meta.SetStatusCondition` (apimachinery `k8s.io/apimachinery/pkg/api/meta`), which updates `LastTransitionTime` only on a status flip.
  3. Patch status once in a `defer` with `client.MergeFrom(base)`, skipping it when `equality.Semantic.DeepEqual(base.Status, obj.Status)`.
- Use `retry.RetryOnConflict` with a re-`Get` only when you must do a full `Update`. With a merge patch (no optimistic lock) or SSA, conflicts on status are mostly gone. Otherwise, returning the Conflict error and letting the workqueue requeue is acceptable and level-safe.
- Never put timestamps or counters that change on every reconcile (for example "lastReconcileTime") in status. They defeat the no-op check and cause write amplification.
- For a database or cache operator (such as Valkey), a reasonable condition set is `Ready` (summary), plus `Available`/`Progressing`/`Degraded` à la Deployment and ClusterOperator, or the CAPI-style `ScalingUp`/`RollingOut`. Pick the polarity per type and document it.

### Gaps
- I did not fetch the CAPI `conditions` utility package (`util/conditions/v1beta2`) docs to cite summary and merge function names.
- I did not fetch the Deployment `Progressing` timeout semantics; `progressDeadlineSeconds` is a known pattern but is not cited here.

## Server-side apply vs CreateOrUpdate/CreateOrPatch vs Update

### Takeaway
As of v0.22 (Aug 2025), controller-runtime has **native, typed SSA**: `Client.Apply(ctx, runtime.ApplyConfiguration, ...ApplyOption)`, plus `SubResource("status").Apply`, supported in the fake client. The old `client.Patch(ctx, obj, client.Apply)` patch type was briefly deprecated, and that deprecation was **reverted** in v0.22.1 and again noted in v0.23.0, so both forms work. Kubebuilder can scaffold ApplyConfigurations for CRDs (`--ssa`, alpha). Prefer SSA with a stable field owner and `ForceOwnership` for child resources that others may also touch. `CreateOrUpdate` and `Update` remain acceptable when you own the whole object.

### Cited Findings
- v0.22.0, breaking: "Client: Add native SSA support"; also "Fakeclient: Add SSA support". v0.22.1: "Revert deprecation of client.Apply". v0.22.3: "Allow SSA after normal resource creation". — [releases p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)
- PR #3253 adds an `Apply` method that "takes a `runtime.ApplyConfiguration`" (merged 23 Jul 2025). A field-validation option was reverted because "the server will always error on additional fields when using SSA". — [controller-runtime PR #3253](https://github.com/kubernetes-sigs/controller-runtime/pull/3253)
- v0.23.0: "Add subresource Apply support", plus `FieldOwner` and `FieldValidation` as client options. v0.24.0: "Update typed ApplyConfigurations with server response". v0.24.1 fixed a regression in Apply typed-error handling. v0.25.0 added scale-subresource Apply in the fake client. — [releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases)
- Client options:
  - `client.ForceOwnership` means "in case of conflicts with server-side apply, the client should acquire ownership"; the doc continues "Most controllers should use this."
  - `client.FieldOwner` sets the field manager.
  - `client.WithFieldOwner(c, owner)` "wraps a Client and adds the fieldOwner as the field manager to all write requests from this client".
  - `client.ApplyConfigurationFromUnstructured` converts unstructured objects.
  
  — [pkg.go.dev client](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client)
- Kubebuilder SSA (alpha):
  - `kubebuilder create api ... --ssa` adds `+genclient` and `+kubebuilder:ac:generate=true` (package level, then per kind) and generates `api/<version>/applyconfiguration/...`.
  - Use SSA when several controllers or users manage the same resource, or when users add labels, annotations or spec fields the controller shouldn't overwrite.
  - For a controller that solely owns and manages the whole resource, `Update()` is "simpler and sufficient".
  - "Always set `client.FieldOwner`", and pass `ForceOwnership` for managed fields.
  
  — [Kubebuilder SSA](https://book.kubebuilder.io/reference/server-side-apply)
- Cluster API reports that its typed Apply path needs controller-runtime >= v0.18 and v1beta2 APIs, and may lack apply configurations for some nested types. The fallback is `client.ApplyConfigurationFromUnstructured`. This comes from a search snippet of a CAPI deploy-preview page, which returned 404 when fetched, so treat it as unverified. — [CAPI apply-configurations (preview)](https://deploy-preview-13243--kubernetes-sigs-cluster-api.netlify.app/developer/architecture/apply-configurations)

### Inferences
- **Audit rules for SSA:**
  1. Send only the fields you own. Never apply a full Go struct built from a `Get`. Typed structs without `omitempty` and pointers send zero values and take ownership of them. ApplyConfigurations (all-pointer builders) exist to avoid this.
  2. Use one stable field manager per controller, for example `valkey-operator` or `valkey-operator/<controller>`. Don't change it between releases, or orphaned managedFields will keep stale ownership.
  3. Mixing `Update` and `Apply` on the same fields gives confusing ownership. Pick one per object.
  4. Owner references can be set inside the apply configuration (`WithOwnerReferences`).
- `controllerutil.CreateOrUpdate` does a Get, a mutate callback, and an Update with the full object. It is simple and correct for wholly-owned children, but it clobbers fields set by other actors, such as admission webhooks or HPA-managed replicas, and can hot-loop when defaulting differs. `CreateOrPatch` reduces that. SSA removes the need for the mutate-diff dance.

### Gaps
- I could not fetch the exact `Client.Apply` signature text, or whether `client.Apply` (the patch type) is formally marked for future removal. The release notes say only that the deprecation was reverted.

## Finalizers, owner references, garbage collection, cross-namespace limits

### Takeaway
Use owner references (`controllerutil.SetControllerReference`) for all same-namespace children so GC cleans them up. Reserve finalizers for external or cross-namespace cleanup. Cross-namespace owner references are invalid and lead to unexpected GC deletion.

### Cited Findings
- "Cross-namespace owner references are disallowed by design." "A namespaced owner **must** exist in the same namespace as the dependent. If it does not, the owner reference is treated as absent, and the dependent is subject to deletion once all owners are verified absent." — [K8s owners & dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)
- Scope rules: "Cluster-scoped dependents can only specify cluster-scoped owners." A cluster-scoped dependent with a namespaced owner is unresolvable and never collected (v1.20+). GC emits a warning Event with reason `OwnerRefInvalidNamespace` (`kubectl get events -A --field-selector=reason=OwnerRefInvalidNamespace`). — [same](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)
- `blockOwnerDeletion` decides whether a dependent blocks foreground deletion of its owner. An admission controller gates who can set it, based on delete permission on the owner. In foreground deletion the `foreground` finalizer waits for dependents with `blockOwnerDeletion=true`. — [same](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)

### Inferences
- Finalizer checklist:
  - Add the finalizer before creating any external resource. Use a domain-qualified name such as `valkey.hyperspike.io/finalizer`.
  - On `DeletionTimestamp != nil`, run the cleanup idempotently, then remove the finalizer with a patch, and return.
  - Never add a finalizer to an object that is already being deleted.
  - Don't use finalizers just to delete same-namespace children; ownerRefs plus GC already do that.
  - Set a `Deleting` condition (CAPI style) so users can see why deletion is blocked.
- With `blockOwnerDeletion=true` (which `SetControllerReference` sets), the operator's RBAC needs `update` on `<kind>/finalizers`. Kubebuilder scaffolds this marker. This comes from my own knowledge and was not verified in the sources I fetched.
- For cross-namespace or cluster-scoped relationships, track them with labels or annotations and clean up through a finalizer, plus `handler.EnqueueRequestsFromMapFunc` watches.

### Gaps
- I did not fetch controller-runtime `controllerutil` docs to cite `SetControllerReference`/`SetOwnerReference` behavior (for example the `AlreadyOwnedError` when another controller ref exists).

## Requeue strategy, errors, watches, predicates, cache scoping, concurrency

### Takeaway
Return errors for transient failures; the rate-limited workqueue backs off. Use `RequeueAfter` for intentional polling. Wrap non-retryable errors in `reconcile.TerminalError`. `Result.Requeue` is deprecated as of v0.21. Prefer watches over polling. Filter with predicates. Scope the cache to reduce memory. Raise `MaxConcurrentReconciles` only after the data justifies it.

### Cited Findings
- `Result.Requeue`: "This setting is deprecated as it causes confusion and there is no good reason to use it." Deprecated in v0.21.0 ("reconcile: Deprecate `Result.Requeue`"); use `RequeueAfter`. `RequeueAfter` "if greater than 0, tells the Controller to requeue the reconcile key after the Duration." — [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile); [releases p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)
- "TerminalError is an error that will not be retried but still be logged and recorded in metrics." — [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile)
- Priority queue:
  - Introduced in v0.20/v0.21, with priority set automatically in handlers and priority retained after Reconcile.
  - Handlers default to `LowPriorityWhenUnchanged`, so initial-list and resync events get low priority.
  - It is **enabled by default in v0.23.0**, and `reconcile.Result` gains an optional `Priority` field ("the priority that will be used if the item gets re-enqueued (also if an error is returned)").
  - v0.25.0 fixed a shutdown deadlock.
  
  — [releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases); [p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2); [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile)
- Other controller options:
  - v0.22.0 added "Implement warmup support for controllers", which starts sources before leader election, and "Add a ReconciliationTimeout option".
  - v0.23.0 added a `reconcile_timeouts_total` metric.
  - v0.23.0: `Source/Kind` delays reconciliation until handlers sync.
  - v0.21.0 added `IsInInitialList` to `TypedCreateEvent`.
  - The controller name-uniqueness validation error now mentions `SkipNameValidation`.
  
  — [releases](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2); [releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases)
- Client-side rate limiting is **off by default since v0.21.0** ("config: Stop enabling client-side ratelimiter by default"). To restore it, set QPS 20 and Burst 30 on rest.Config. — [releases p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)
- Cache: v0.22.4 and v0.23.0 added fine-grained per-object `SyncPeriod` configuration. v0.23.1: the cache reader waits for sync when `ReaderFailOnMissingInformer` is true. v0.24.0: `IndexField` no longer blocks until the informer syncs. v0.25.0 added a `TypedInformer` source. — [releases](https://github.com/kubernetes-sigs/controller-runtime/releases)
- CAPI tuning guidance:
  - Concurrency and QPS should be raised carefully.
  - CAPI uses a 10m resync versus controller-runtime's 10h default.
  - "it is always better to watch for events" than to requeue while waiting.
  - "non-relevant changes should be filtered out whenever possible".
  - Avoid uncached list calls.
  - Watch work-queue depth and reconcile duration metrics.
  - "Only optimize if there is clear evidence of an issue."
  
  — [CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning)
- Community: owning every Pod without filtering "can easily create a hot reconcile loop". Raising QPS alone should not be used to hide a hot loop. Fix hot loops before raising concurrency. — [golinuxcloud](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/); [golinuxcloud perf tuning](https://www.golinuxcloud.com/controller-runtime-performance-tuning/)

### Inferences
- Error-return pattern:
  - `return ctrl.Result{}, err` for transient failures (exponential backoff via the default rate limiter).
  - `return ctrl.Result{RequeueAfter: 30*time.Second}, nil` when waiting on something not watchable, such as an external system or a Valkey replication-link status check.
  - `return ctrl.Result{}, reconcile.TerminalError(err)` for invalid spec, and also set a condition. Don't return both an error and `RequeueAfter`; the error wins and the Result is ignored (controller-runtime logs a warning). That last point is from my own knowledge and is uncited.
- Watch-setup checklist:
  - `For(&v1.Kind{}, builder.WithPredicates(predicate.GenerationChangedPredicate{}))`. Optionally OR it with `LabelChangedPredicate`/`AnnotationChangedPredicate` if labels or annotations drive behavior.
  - `Owns(&appsv1.StatefulSet{})`, `Owns(&corev1.Service{})`.
  - `Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(...))` together with a field indexer for referenced Secrets.
  - Do not watch Pods unfiltered.
- Cache scoping: use `cache.Options{ByObject: {&corev1.Secret{}: {Label: selector}}}` and `DefaultNamespaces` to reduce memory, especially for Secrets and ConfigMaps cluster-wide. Use `metadata-only` watches (`builder.OnlyMetadata`) for large kinds. These are known controller-runtime APIs that I did not cite this session.
- Since client QPS limiting is no longer on by default, size `MaxConcurrentReconciles` against API server load and set QPS/Burst explicitly if needed.

### Gaps
- I did not fetch the `builder`/`predicate`/`cache` package docs, so the `GenerationChangedPredicate`, `ByObject` and `OnlyMetadata` semantics above are from background knowledge (supported only by the secondary golinuxcloud sources).
- TerminalError's introduction version (v0.15 per my recollection) and whether TerminalError is suppressed from backoff metrics are unconfirmed.

## Splitting large reconcilers; patterns from mature operators

### Takeaway
Kubebuilder recommends one controller per Kind. Mature operators structure a large reconcile as ordered sub-reconcilers or phases that each return `(ctrl.Result, error)`, aggregate errors, and patch status once at the end.

### Cited Findings
- Kubebuilder: "Avoid a design solution where the same controller reconciles more than one Kind", citing complexity, scalability, the SRP, error isolation and concurrency. — [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)
- Cluster API: a single deferred patch-helper write at the end of the loop. Conditions summarise sub-steps, for example the Cluster `RollingOut` condition is a "Summary of `RollingOut` conditions from ControlPlane, MachineDeployments and MachinePools". — [CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning); [CAPI status proposal](https://github.com/kubernetes-sigs/cluster-api/blob/main/docs/proposals/20240916-improve-status-in-CAPI-resources.md)

### Inferences
- Common structure: `reconcileDelete` vs `reconcileNormal`, then `phases := []func(ctx, scope) (ctrl.Result, error){r.reconcileConfig, r.reconcileServices, r.reconcileStatefulSet, r.reconcileReplication}`. Run them in order. Stop on the first error, or keep going and collect errors with `kerrors.NewAggregate`. Merge Results with the lowest `RequeueAfter`. Each phase sets its own condition. This mirrors CAPI's `KubeadmControlPlane`/`Machine` controllers; that is my recollection and was not fetched.
- Use a "scope" struct (CAPI pattern) to carry the object, patch helper, logger and derived data between phases.

### Gaps
- **I did not fetch any sources for CloudNativePG, Prometheus Operator or cert-manager in this session.** Claims about their internals (CNPG's instance-manager split and per-instance HTTP status polling, Prometheus Operator's custom informer/workqueue use without controller-runtime, cert-manager's per-resource controllers and `issuer` sub-controllers) are uncited and should be verified before reuse.

## Events, structured logging, leader election

### Takeaway
controller-runtime v0.23 migrated to the `events.k8s.io` API. Use `mgr.GetEventRecorder(name)` returning `k8s.io/client-go/tools/events.EventRecorder`, with `Eventf(regarding, related, type, reason, action, note, ...)`. `GetEventRecorderFor` is deprecated, and RBAC must target the `events.k8s.io` group. Log with contextual structured logging (`ctrl.LoggerFrom(ctx)`), using Kind-named keys and `klog.KObj`.

### Cited Findings
- v0.23.0: migration to the new events API; "RBAC must use the `events.k8s.io` API group instead of core". v0.25.0, breaking: "new EventRecorder interface in Events". — [releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases)
- Kubebuilder migration (secondary source, a Kubebuilder PR):
  - The import moves from `tools/record` to `tools/events`.
  - The type moves from `record.EventRecorder` to `events.EventRecorder`.
  - `GetEventRecorderFor()` becomes `GetEventRecorder()`; the old call is deprecated (SA1019).
  - The signature is `Eventf(regarding runtime.Object, related runtime.Object, eventtype, reason, action, note string, args ...interface{})`.
  - The RBAC marker is `// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch`.
  
  — [Kubebuilder raising events](https://book.kubebuilder.io/reference/raising-events); [kubebuilder PR #5378 (mirror)](https://github.1485827954.workers.dev/kubernetes-sigs/kubebuilder/pull/5378); [client-go tools/events](https://pkg.go.dev/k8s.io/client-go/tools/events)
- API conventions on events:
  - "Events are complementary to status information."
  - Emit them for situations "users or administrators should be alerted about".
  - Use "unique, specific, short, CamelCase reason[s]".
  - "Accumulate repeated events in the client".
  
  — [API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)
- Kubebuilder logging: use Kubernetes logging conventions rather than Go error-string style. Messages start with a capital letter, have no trailing period and use the past tense; name the object type; log key/value pairs. — [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)
- CAPI logging:
  - Keys for objects are "the Kind in upper camel case", with values from `klog.KObj(obj)` or `klog.KRef(ns, name)`.
  - Other keys are lowerCamel, for example `resourceVersion`.
  - Don't repeat keys the logger already has.
  - Use `ctrl.LoggerFrom(ctx)` / `ctrl.LoggerInto`.
  - `Info` at levels 0–3 is for state changes; skips and requeues go to `V(5)`; verbosity should never exceed 5.
  - Message forms: "Deleting Machine foo" before an action, "Machine foo deleted" after it.
  
  — [CAPI logging](https://cluster-api.sigs.k8s.io/developer/core/logging)
- Warmup (v0.22) lets controller sources start before leader election is won, which shortens failover. — [releases p2](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)

### Inferences
- Leader-election checklist (background knowledge, uncited): enable `LeaderElection` with a unique `LeaderElectionID`, and set `LeaderElectionReleaseOnCancel: true` only if the process exits immediately after the manager stops. Use the default Lease lock. Webhooks and metrics run on all replicas, and only controllers are gated.
- Emit events only on transitions (created child, failover triggered, invalid spec), not on every reconcile. The events API's series and aggregation reduce, but don't eliminate, the spam.

### Gaps
- I did not fetch controller-runtime's `leaderelection` docs or the `EnableWarmup` option docs.

## Common anti-patterns (audit list)

### Takeaway
Most production bugs come from edge-triggered logic, status-write hot loops, full-object `Update`s that clobber other writers, unfiltered watches, polling instead of watching, and trusting a stale cache.

### Cited Findings
- Event-type-specific reconcile logic; one controller for many Kinds; ignoring API conventions; Go-style log strings. — [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)
- Requeue-polling instead of watching; uncached lists in every reconcile; several writes per reconcile instead of one deferred patch; disabling the cache instead of tolerating staleness. — [CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning)
- Status writes re-triggering reconcile; unfiltered Pod watches; accidental spec writes; aggressive `RequeueAfter`; expensive predicates; wide LISTs; raising QPS or concurrency to mask hot loops. — [golinuxcloud](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/)
- Cross-namespace ownerRefs, which lead to unexpected GC deletion. — [K8s owners & dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/)
- Using deprecated `Result.Requeue`; using core-group event RBAC or `GetEventRecorderFor` after v0.23. — [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile); [releases](https://github.com/kubernetes-sigs/controller-runtime/releases)
- `phase` enums in new APIs (deprecated by the API conventions, though CAPI keeps them). Free-form `FailureReason`/`FailureMessage` fields instead of conditions. — [API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md); [CAPI proposal](https://github.com/kubernetes-sigs/cluster-api/blob/main/docs/proposals/20240916-improve-status-in-CAPI-resources.md)
- A Red Hat Developers article (Jul 2026) covers "5 anti-patterns [that] cause Kubernetes operator vulnerabilities". I found it in search but did not fetch it. — [Red Hat Developers](https://developers.redhat.com/articles/2026/07/06/5-anti-patterns-cause-kubernetes-operator-vulnerabilities)

### Inferences
- Additional anti-patterns to check, from background knowledge and uncited:
  - Returning both `err` and a non-zero Result.
  - Using `time.Sleep` inside Reconcile.
  - Making blocking network calls without a context timeout (now mitigable with `ReconciliationTimeout`).
  - Mutating the cached object returned by a Get and then comparing against it, instead of DeepCopy.
  - Writing non-deterministic content (map iteration order, timestamps) into generated ConfigMaps or Secrets, which causes perpetual diffs and rollouts.
  - Generating random passwords on every reconcile instead of only when the Secret is missing.

### Gaps
- I did not fetch the Red Hat anti-patterns and operator-cache articles (2026), or the operator-sdk best-practices page.
