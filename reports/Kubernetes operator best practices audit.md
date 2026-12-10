# Fix the plumbing before rebuilding the operator

hyperspike/valkey-operator is ahead of most Redis/Valkey operators on Valkey cluster mechanics: atomic slot migration, failover-first partitioned rollouts, persistence-mode switches without restarts, and multi-cluster homing. It falls behind 2026 controller-runtime practice in the Kubernetes plumbing around those mechanics. The main gaps are these: the Valkey status has no `observedGeneration` and no `Ready` condition; about 13 status writes per reconcile use unconditional `Status().Update`; children are written with full-replace `Update` instead of server-side apply; the primary watch has no predicate; reconcile blocks on `time.Sleep` and poll loops; leader election is off in the shipped manifest; the metrics endpoint is unauthenticated; and the CR spec is mutated by the controller. Several of these are real correctness or safety bugs rather than style issues: a nil-pointer dereference in the PDB path, an error checked only after its result is used, and the Valkey password visible on the process command line. All of these fixes are cheap compared with the architectural question in issue #437, and they lower the risk of answering it. The recommended order is as follows. Phase 0 fixes safety bugs and secure defaults (about 1–2 weeks). Phase 1 makes status and watches honest (about 2–3 weeks). Phase 2 splits the 4,068-line `valkey_controller.go` into pure builders, an SSA apply layer and a Valkey-protocol package (about 4–6 weeks). Phase 3 closes the CI, observability and RBAC gaps. Phase 4 makes the per-node-workload decision. For that decision, the official valkey-io operator's "single-replica StatefulSet per node" design, together with its readiness gate and guarded-takeover rules, is the reference to borrow.

All effort estimates in this report are the author's judgement and have not been measured. Code references point to commit `60613cb`. Line numbers come from the codebase inventory and will drift as work lands.

## Current practice centres on level-triggered reconcile, one status write, and SSA

The baseline is stable, but controller-runtime has changed its tools a good deal in the last 18 months. Reconciliation must be **level-based and idempotent**, so the controller drives toward the latest spec regardless of which event fired ([K8s API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md); [Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)). Status lives behind a `/status` subresource as `[]metav1.Condition` keyed by `type`, with a summary `Ready` condition, a required `Reason`, and `observedGeneration` so clients can tell whether status reflects the current spec. `phase` enums are deprecated for new APIs ([API conventions](https://raw.githubusercontent.com/kubernetes/community/master/contributors/devel/sig-architecture/api-conventions.md)). Cluster API's v1beta2 redesign is the most mature reference. It standardises `Available`/`Ready`/`UpToDate`/`ScalingUp`/`ScalingDown`/`RollingOut` conditions and replaces free-form failure fields with conditions ([CAPI status proposal](https://github.com/kubernetes-sigs/cluster-api/blob/main/docs/proposals/20240916-improve-status-in-CAPI-resources.md)). It also writes status **once, in a deferred patch at the end of reconcile, and only when something changed** ([CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning)).

The toolchain moved under that baseline. **controller-runtime v0.22 (Aug 2025) added native typed server-side apply** through `Client.Apply` with ApplyConfigurations. v0.23 added subresource apply. The brief deprecation of the `client.Apply` patch type was reverted, so both forms work ([controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2); [releases p1](https://github.com/kubernetes-sigs/controller-runtime/releases)). Kubebuilder's guidance is to use SSA with a stable `FieldOwner` and `ForceOwnership` wherever other actors (users, webhooks, cloud LB controllers) may touch the same object. `Update` is "simpler and sufficient" only when the controller solely owns the whole resource ([Kubebuilder SSA](https://book.kubebuilder.io/reference/server-side-apply)). Other changes:

- `Result.Requeue` was deprecated in v0.21.
- The priority queue became the default in v0.23.
- Events moved to the `events.k8s.io` API, so RBAC must target that group.
- Client-side QPS rate limiting has been **off by default since v0.21**, so concurrency must be sized against API-server load.
- v0.25 (Sep 2026) added an experimental `ReadYourWritesConsistency` mode. It is documented as broken for multi-namespace caches as of v0.25.2.

Sources for the list: [pkg.go.dev reconcile](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/reconcile); [releases](https://github.com/kubernetes-sigs/controller-runtime/releases). On the Kubernetes side, v1.36 shipped stale-cache mitigation for in-tree controllers, and the blog says the same semantics are coming to controller-runtime ([K8s blog](https://kubernetes.io/blog/2026/04/28/kubernetes-v1-36-staleness-mitigation-for-controllers/)). Until then, deterministic child names, `AlreadyExists` tolerance, and optimistic concurrency remain the defence.

The common anti-patterns are well catalogued:

- edge-triggered logic
- status writes that retrigger reconcile because the primary watch has no `GenerationChangedPredicate`
- full-object `Update`s that clobber other writers
- polling via requeue where a watch would do
- uncached lists every reconcile
- several writes per reconcile instead of one patch

Sources: [CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning); [golinuxcloud](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/). CAPI's tuning page also says that "it is always better to deal with stale reads/memory consumption than disabling caching", which bears directly on hyperspike's cache design.

For API design, upstream now says plainly that CRDs should **not use admission webhooks for validation or defaulting**. Use OpenAPI defaults and CEL `x-kubernetes-validations` instead, with ValidatingAdmissionPolicy (GA in 1.30) and MutatingAdmissionPolicy (GA in 1.36) for cross-cutting rules ([admission webhook good practices](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/); [MAP docs](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy)). Validation ratcheting applies to all CRDs from v1.30, so a later release can tighten schema rules without breaking updates to existing objects. Transition rules (`oldSelf`) are never ratcheted ([CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)). kube-api-linter (KAL) enforces most API conventions mechanically as a golangci-lint plugin, covering optional/required markers, `nobools`, `nophase`, `ssatags` and conditions ([KAL linters](https://github.com/kubernetes-sigs/kube-api-linter/blob/main/docs/linters.md)). For versioning, hub-and-spoke conversion webhooks remain the pattern, and **StorageVersionMigration is GA and on by default in v1.37** ([v1.37 blog](https://kubernetes.io/blog/2026/08/31/kubernetes-v1-37-storage-version-migration-ga/)).

For security and observability, the Kubebuilder scaffold has served metrics on **:8443 behind `filters.WithAuthenticationAndAuthorization`** since v4.1.0. That approach replaces the now-dead kube-rbac-proxy ([Kubebuilder metrics](https://book.kubebuilder.io/reference/metrics); [discussion #3907](https://github.com/kubernetes-sigs/kubebuilder/discussions/3907)). RBAC good practice treats list/watch on Secrets as equivalent to reading them, and treats create on workloads as access to everything in the namespace ([RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)). Testing guidance is layered. Pure builders get no client. Reconciler error paths use the fake client with interceptors. Anything involving SSA, CEL, watches or resourceVersion goes to envtest, because the fake client's own docs say "when in doubt" use envtest ([fake client](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/fake); [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing)). Mature stateful operators run kind-based e2e in CI across a version matrix: CloudNativePG tests Kubernetes 1.31–1.37 on every commit ([CNPG e2e](https://cloudnative-pg.io/docs/1.30/e2e/)).

## Valkey-specific practice: trust slot ownership, gate on sync, never auto-takeover durable data

A Valkey cluster operator inherits Valkey's own invariants. **Node identity lives in `nodes.conf` and survives IP changes**. `CLUSTER FORGET` imposes only a 60-second ban, so it must reach every remaining node inside that window or gossip re-adds the node. Promotion requires a majority of slot-owning primaries ([Valkey cluster spec](https://valkey.io/topics/cluster-spec/)). The three `CLUSTER FAILOVER` modes differ sharply in safety. The default is graceful and has no data-loss window. `FORCE` skips the primary handshake. `TAKEOVER` "violates the last-failover-wins principle" and can run inside a minority partition. In every mode, an `OK` reply means only that the failover was *scheduled* ([CLUSTER FAILOVER](https://valkey.io/commands/cluster-failover/)). Valkey 9.0 (GA October 2025) added atomic slot migration through `CLUSTER MIGRATESLOTS`, measured at 4.6–9.5x faster than key-by-key migration and free of `ASK` redirects ([Valkey blog](https://valkey.io/blog/atomic-slot-migration/)). It also added `shutdown-on-sigterm failover`, which makes a primary hand off its slots on SIGTERM, including for drains and evictions the operator never started ([valkey-io valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)).

Most bugs in this space come from full-restart IP churn. OT-Container-Kit's tracker shows the same failure repeatedly: nodes keep stale IPs after a full restart and the operator loops on "cluster create" instead of repairing with `CLUSTER MEET` ([OT #1952](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1952); [#1722](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1722)). Scale-down that never removes the node from the cluster is a second recurring bug ([OT issues](https://github.com/OT-CONTAINER-KIT/redis-operator/issues)).

The official **valkey-io/valkey-operator** (v0.10.0, Nov 30 2026, still `v1alpha1` and self-described as not production-ready) is the best design reference despite its maturity label. Its docs encode hard-won rules ([valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md); [architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)):

- In cluster mode, a node's role comes from **slot ownership, not `INFO role`**, because a restarting replica briefly reports `role:master`.
- Rolls go one node at a time, replicas before primary. The primary is identified from live state and handed off with a graceful failover first.
- Each pod carries a `valkey.io/initial-sync-complete` **readiness gate**, so the cluster-wide `maxUnavailable: 1` PDB cannot let a drain evict a primary while its replacement replica is still copying data.
- With persistence and no quorum, the operator **refuses automatic TAKEOVER**. It sets `Degraded=True/AwaitingManualTakeover` and waits for a resourceVersion-checked `valkey.io/force-takeover` annotation, because "a timer cannot distinguish a dead primary from a partitioned or slow-restarting one".
- Internal ACL users (`_operator`, `_replication`, `_exporter`) get **two-phase dual-password rotation**.
- A live-settable config allowlist (`maxmemory`, `maxmemory-policy`, `maxclients`) is applied with `CONFIG SET` without rolling pods.
- Announce type is configurable (IP or hostname), and a `TLSEndpointWarning` is raised when TLS is used with IP announce.
- A RolePoller exists because "a failover between two healthy pods moves nothing in Kubernetes".

At the workload level there are two schools of thought. CloudNativePG manages Pods and PVCs directly because StatefulSet cannot resize PVCs, cannot order updates by role, and recreates deleted PVCs ([CNPG controller.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/controller.md)). It then needs an in-pod instance manager with a primary lease to rebuild fencing ([CNPG instance_manager.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/instance_manager.md)). The official Valkey operator takes a middle path: a `ValkeyNode` CR per pod backed by a **single-replica StatefulSet** (or Deployment for caches). That gives per-node control while keeping the StatefulSet's at-most-one identity guarantee, and it keeps the cluster healing even when the operator is down. The cost is that a pod stuck Terminating on a dead node blocks replacement ([valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)). Backups are weak across every Valkey operator surveyed. No Valkey operator offers CNPG-grade Backup/ScheduledBackup/restore CRDs ([Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)).

## Where hyperspike stands: strong on Valkey semantics, weak on Kubernetes contracts

The table scores the codebase against the practices above. "Gap" means a deviation worth fixing; "Bug" means a concrete correctness or safety defect.

| Area | Current state (commit 60613cb) | Verdict |
|---|---|---|
| Reconcile shape | One 216-line `Reconcile` running ~20 `upsert*` steps in order, with `nolint:gocyclo` ([valkey_controller.go:182-397](../internal/controller/valkey_controller.go)). Starts with Get. Child names are deterministic | Level-based in spirit; gap in structure |
| Status | `Ready bool`, no top-level `observedGeneration` ([valkey_types.go:509-534](../api/v1/valkey_types.go)); printer column reads `.status.ready` (613). Conditions exist only for persistence, hibernation and storage, each with an ObservedGeneration | Gap (Global and StreamGroup already do this right) |
| Status writes | ~13 `Status().Update` sites; several per reconcile; no conflict retry; failures often only logged (314, 360, 411, 741, 3942, 3982; persistence.go 548/702/741/755; hibernation.go 66/90/146/175) | Gap, conflict-prone |
| Child writes | Create→AlreadyExists→full `Update` with an object lacking resourceVersion for ~10 kinds ([788-830, 905-915, 2235-2244…](../internal/controller/valkey_controller.go)); hand-rolled StatefulSet diff (3590-3690); SSA only for CRD install ([install.go:99-100](../internal/crds/install.go)) | Gap: clobbers foreign annotations and LB fields |
| Spec mutation | `detectClusterDomain` writes `spec.clusterDomain` via `r.Update` after listing pods in hardcoded `cert-manager` ns and reverse-DNS (2733-2783); mostly dead because CRD defaults `cluster.local` ([valkey_types.go:122](../api/v1/valkey_types.go)) | Bug / anti-pattern; forces `valkeys update` and cluster-wide pod-list RBAC |
| Watches | `For(Valkey)` with no predicate; `Owns(StatefulSet)` only; Services, ConfigMaps, Secrets, PDB, Deployment, Certificate and ServiceMonitor unwatched; `MaxConcurrentReconciles: 4` ([4014-4033](../internal/controller/valkey_controller.go)) | Gap: self-triggered reconciles; drift on unwatched children goes unseen until the 5-minute requeue |
| Cache | `DisableFor` 14 types including Pod, Secret, Service, ConfigMap (3990-4012, issue #404); Secrets re-read from the API server on every per-pod client creation (1480-1534) | Deliberate trade-off, but against CAPI guidance; API-call amplification |
| Requeue / blocking | Hardcoded 5s requeues; `time.Sleep(1s)` per pod in `setClusterAnnounceIp` (1578); slot-migration poll every 500ms ([reshard.go:790-810](../internal/controller/reshard.go)); snapshot poll up to 30s ([persistence.go:385-401](../internal/controller/persistence.go)) | Gap: a long reshard pins one of four workers |
| Invalid spec | Plain error → exponential backoff; no condition; no Event (191-194) | Gap: should be `TerminalError` + condition |
| Finalizers / ownership | `SetControllerReference` on every child; no finalizers; all same-namespace | Correct (no external resources need cleanup) |
| Events | 66 sites on the new `events/v1` recorder API | Good |
| API / CRD | Single `hyperspike.io/v1`; CEL used for immutability (e.g. storage type, standalone); bools such as `standalone`, `anonymousAuth`; typo "Volumme Permissions" (617) | Mostly good; KAL would flag bools and the missing summary condition |
| Manager | `--leader-elect=false`, `replicas: 1` in manifest; metrics plain HTTP :8080 with no `FilterProvider` ([main.go:143-149](../cmd/manager/main.go)); zap `Development: true` (103-105); `/readyz` is `Ping` (252-259); config bootstrap logs errors and continues, ignores `ParseInt` error (177-226) | Gap; leader election off is a latent dual-writer hazard |
| RBAC / pod security | ClusterRole with cluster-wide Secret CRUD, CRD create, `valkeys` full CRUD ([role.yaml](../config/rbac/role.yaml)); manager lacks `readOnlyRootFilesystem` and `seccompProfile`; no namespace-scoped mode | Gap |
| Valkey security | Password passed as `--requirepass $(VALKEY_PASSWORD) --primaryauth …` args (534-535, 560), visible in process list; `tls-auth-clients no`; Envoy `@TODO mtls auth` (1884); single default user | Bug (password exposure); gap vs valkey-io ACL/mTLS |
| Cluster ops | Direct pooled-less valkey-go clients per pod IP (no exec), new client per call; MIGRATESLOTS with legacy MIGRATE fallback ([reshard.go:517-830](../internal/controller/reshard.go)); failover-first partitioned rollout ([rollout.go:44-386](../internal/controller/rollout.go)); surge StatefulSet ([surge.go](../internal/controller/surge.go)); `CLUSTER FAILOVER TAKEOVER` at 1159 | Strong; TAKEOVER usage and FORGET fan-out need audit |
| PDB / placement | One `maxUnavailable: 1` PDB, not configurable; nil deref if MaxUnavailable unset (2893); preferred hostname anti-affinity weight 1 (3709-3749) | Bug (nil deref); gap (no sync readiness gate) |
| Testing | envtest + unit + docker-backed Valkey tests; substantial kubectl-driven e2e (1,183 lines) **not run in CI**; coverage 37.9%, `initCluster` 20.1% | Gap: riskiest code is the least gated |
| Observability | controller-runtime defaults + 3 stream-group counters; no cluster-operation metrics; 44 unconditional `Info` logs, double-logging on error | Gap |
| Packaging | Self-installs CRDs via SSA, skipping if a newer operator version has annotated them ([install.go:72-121](../internal/crds/install.go)); helmify chart generated from kustomize; signed chart + cosign images + OLM bundle | Good design. Solves Helm's `crds/` no-upgrade problem ([Helm CRD practices](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/)) |

These gaps compound. Because the `For()` watch has no predicate, each of the several `Status().Update` calls in a reconcile enqueues another reconcile. That raises the chance of 409 conflicts under four workers, and those conflicts are frequently only logged. Because readiness is a bool with no `observedGeneration`, neither Argo/Flux health checks nor `kubectl wait --for=condition=Ready` can tell whether the reported state is current. And because the riskiest logic (initCluster at 20% coverage, failover, reshard) is covered only by e2e and docker tests that CI never runs, any refactor of that logic is currently done blind. That last point drives the ordering below. **CI-gated e2e has to come before the structural refactor**, not after.

## Phase 0 and 1: fix safety bugs, then make status honest (about 3–5 weeks)

### Phase 0 removes bugs and unsafe defaults with almost no design risk

Everything in Phase 0 is independent, PR-sized, and safe to ship in a patch release. The table orders the items by risk removed per hour spent. Effort codes: S is under a day, M is 2–5 days.

| # | Change | Where | Effort |
|---|---|---|---|
| 0.1 | Guard the PDB update against nil `MaxUnavailable` (user switched to `minAvailable`), and compare the whole desired spec | [valkey_controller.go:2881-2898](../internal/controller/valkey_controller.go) | S |
| 0.2 | Check the `getClusterNodes` error before dereferencing `nodes` in `buildCluster`; replace the literal 16384 with `clusterSlots` | 942-961, 947-948 | S |
| 0.3 | Fix `setClusterAnnounceIp`: stop calling `logger.Error` with nil err, return the `ConfigGet` error, replace `defer Close()` inside the loop, and remove `time.Sleep(1s)` (requeue instead); stop swallowing its errors into a 5s requeue | 1536-1597, 379-381 | S |
| 0.4 | Fail fast in manager config bootstrap: handle `InClusterConfig`/`NewForConfig`/ConfigMap errors and the `ParseInt` error instead of logging and continuing | [main.go:177-226](../cmd/manager/main.go) | S |
| 0.5 | Turn leader election **on** in the shipped manifest and Helm values (keep replicas 1 if desired); consider `LeaderElectionReleaseOnCancel` | [config/manager/manager.yaml](../config/manager/manager.yaml), main.go:155-167 | S |
| 0.6 | Secure metrics: set `FilterProvider: filters.WithAuthenticationAndAuthorization`, serve :8443, add tokenreviews/subjectaccessreviews RBAC and a metrics-reader role; update the ServiceMonitor | main.go:143-149, [manager_metrics_patch.yaml](../config/default/manager_metrics_patch.yaml) | M |
| 0.7 | Production logging defaults: `Development: false` for manager; replace `zap.NewExample()` in sidecar | main.go:103-105, [cmd/sidecar/daemon.go:79](../cmd/sidecar/daemon.go) | S |
| 0.8 | Remove `detectClusterDomain` spec write and cert-manager pod probing; rely on the CRD default/`CLUSTER_DOMAIN` env. Drops the `valkeys update` and cluster-wide pod list in `cert-manager` | 2733-2783 | S |
| 0.9 | Stop passing the password on the command line: render `requirepass`/`primaryauth` into a Secret-mounted config include (or use valkey's config-file reading) | 534-535, 560 | M |
| 0.10 | Invalid spec → `reconcile.TerminalError` + `Ready=False/InvalidSpec` condition + Warning Event | 191-194 | S |
| 0.11 | Add explicit dial and command timeouts on all valkey-go clients (only global.go sets them today) | 1480-1534, [global.go:1092-1093](../internal/controller/global.go) | S |
| 0.12 | Harden manager pod: `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`; `/readyz` should reflect cache sync | manager.yaml, main.go:252-259 | S |
| 0.13 | Hygiene: fix "Volumme" printer column, remove commented `waitForPod` block, scaffold leftovers, pin `gosec@master`/`trivy-action@master` to SHAs | [valkey_types.go:617](../api/v1/valkey_types.go), 2786-2835, 104-109, 184; [scan.yaml:42,99](../.github/workflows/scan.yaml) | S |
| 0.14 | Audit `CLUSTER FAILOVER TAKEOVER` (1159) and `CLUSTER FORGET` (1173). TAKEOVER must never run automatically against persistent shards without quorum; FORGET must reach all remaining nodes within 60s ([Valkey cluster spec](https://valkey.io/topics/cluster-spec/)) | 1159-1173 | M |

Item 0.14 is listed as an audit rather than a fix because the inventory did not trace the conditions under which `initCluster` issues TAKEOVER. If it can fire on a persistent cluster during a partition, it is the single most dangerous line in the codebase, and the fix is to copy the valkey-io `AwaitingManualTakeover` pattern. Item 0.9 changes pod templates and will roll every Valkey pod, so ship it with release notes or bundle it with another template change. Item 0.5 is the most important of the cheap fixes. With leader election off, anyone who scales the Deployment to two replicas gets two operators issuing failovers and slot migrations concurrently.

In parallel, add a **kind-based e2e job to CI**. Even a PR-blocking subset of the existing Ginkgo suite would do: create, scale up/down without key loss, rollout with replicas, and operator restart mid-surge ([e2e_test.go:581-1180](../test/e2e/e2e_test.go)). Use Ginkgo labels to separate a fast PR tier from a nightly full tier, as CAPI and CNPG do ([CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing); [CNPG e2e](https://cloudnative-pg.io/docs/1.30/e2e/)). Estimate M to L, depending on runner capacity for a 60-minute suite. Nothing in Phase 2 should merge without this job.

### Phase 1 makes status and watches trustworthy

Phase 1 changes the API surface additively and is the main enabler for GitOps users.

**1.1 Add `status.observedGeneration` and a standard condition set to `Valkey`.** The conditions are `Ready` (summary), plus `Available`, `Progressing` (or CAPI-style `ScalingUp`/`ScalingDown`/`RollingOut`/`Resharding`), and `Degraded`. Keep the existing `PersistenceApplied`/`Hibernated` conditions. Keep `status.ready` for one or two releases for backward compatibility, derived from the `Ready` condition, and move the printer column to the condition ([valkey_types.go:509-534, 613](../api/v1/valkey_types.go)). ValkeyGlobal and ValkeyStreamGroup already carry `observedGeneration`, so the pattern exists in-repo. Effort: M.

**1.2 Collapse the ~13 status writes into one deferred patch per reconcile.** Snapshot with `base := valkey.DeepCopy()`, mutate with `meta.SetStatusCondition`, and in a `defer` call `Status().Patch(ctx, valkey, client.MergeFrom(base))` only when `!equality.Semantic.DeepEqual(base.Status, valkey.Status)`. global.go and streamgroup.go already use `Status().Patch(MergeFrom)` ([global.go:287](../internal/controller/global.go), [streamgroup.go:129](../internal/controller/streamgroup.go)). hibernation.go and persistence.go must stop writing status themselves and only mutate the in-memory object. Effort: M, touching four files.

**1.3 Filter the primary watch.** Add `builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))` on `For(&Valkey{})`. Annotations must still trigger reconciles because future pause or force-takeover annotations depend on them. Once status writes no longer self-trigger, the 5-minute `nodeStatusRefresh` requeue becomes the explicit poll for Valkey-internal state, which is how CAPI and valkey-io treat non-watchable state ([4014-4033](../internal/controller/valkey_controller.go)). Effort: S, but do it *after* 1.2, otherwise the "silent operator" failure mode appears ([golinuxcloud](https://www.golinuxcloud.com/avoid-kubernetes-operator-reconcile-loop-explosions/)).

**1.4 Watch the children you create.** Add `Owns()` for Service, ConfigMap, Secret, PDB and Deployment, so drift is repaired promptly instead of on the next 5-minute tick. This collides with the issue #404 decision to disable caching for those types. The reconciliation is to re-enable caching **scoped by label selector** via `cache.Options.ByObject` (`app.kubernetes.io/managed-by=valkey-operator` or the existing instance label). That bounds memory and avoids caching every Secret in the cluster. It still requires list/watch RBAC on those types, which #404 worried about; see the decisions section. Effort: M.

**1.5 Cache credentials per reconcile.** Read the password and CA Secrets once per reconcile and pass them down, instead of re-fetching them in `clientOption` for every pod client ([1480-1534](../internal/controller/valkey_controller.go)). A longer-lived connection pool keyed by pod address, as valkey-io does with an idle PING ([clusterstate-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/clusterstate-design.md)), belongs in Phase 2. Effort: S.

## Phase 2 and 3: split the god file, adopt SSA, then close CI, metrics and RBAC gaps (about 6–10 weeks)

### Phase 2 restructures valkey_controller.go around builders, an apply layer and a protocol package

The 4,068-line file is hard to read, but that is not the main problem. The structure couples three concerns that change for different reasons and need different tests:

- desired Kubernetes objects (pure functions)
- writing them to the API server (side effects, ownership)
- the Valkey protocol state machine (network I/O to pods)

The target layout follows the CAPI "scope + ordered phases" pattern ([CAPI tuning](https://cluster-api.sigs.k8s.io/developer/core/tuning)).

**2.1 Extract pure builders (L).** Move `reconcileStatefulSet`'s object construction (3194-3692, 498 lines), the Service/ConfigMap/Secret/PDB/ServiceMonitor builders, and the 181-line Envoy template (1861-2042) into `internal/resources/` (or `internal/builder/`). Each takes the CR plus operator config and returns objects, with no client. Add table and golden tests under `testdata/`. This is mechanical and low-risk once e2e gates exist, and it alone should lift coverage substantially, because builders are the easiest code to unit-test ([CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing)).

**2.2 Replace hand-rolled upserts with SSA (L).** Use `client.Apply` with typed ApplyConfigurations from `k8s.io/client-go/applyconfigurations`, one stable field manager (`valkey-operator`, never renamed), and `ForceOwnership` ([Kubebuilder SSA](https://book.kubebuilder.io/reference/server-side-apply)). This removes the ~10 duplicated Create/AlreadyExists/Update blocks and stops the operator clobbering cloud-LB annotations on per-pod LoadBalancer Services. It also deletes most of the StatefulSet `updateReasons` diffing (3590-3690), because the API server becomes the differ. Three cautions apply:

- **Apply ApplyConfigurations, never full typed structs**, which would claim ownership of zero values.
- Objects previously written with `Update` carry an `Update`-type managedFields entry. The first Apply must take ownership cleanly, which controller-runtime v0.22.3 explicitly fixed ("Allow SSA after normal resource creation", [releases](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)). Test this upgrade path in e2e.
- **SSA does not replace partition gating for the StatefulSet.** The template apply and the `partition` patch in [rollout.go:384](../internal/controller/rollout.go) must be ordered so a template change never lands with partition 0. Migrate the StatefulSet last, after Services, ConfigMaps, Secrets and the PDB.

**2.3 Extract the Valkey protocol layer (L).** Move `getClient`, `getClusterNodes`, `checkState`, `initCluster` (964-1298, 334 lines, 20% covered), `balanceNodes`, and the reshard planner into an `internal/valkey` (or `internal/cluster`) package behind an interface. Model it on valkey-io's `GetClusterState`, which takes an observed-state-only snapshot, fans out once per pod, records unreachable nodes as `IncompleteScrape`, and reuses pooled clients ([clusterstate-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/clusterstate-design.md)). Planning functions take a snapshot and return actions, so they become unit-testable without Docker. Determine role from `myself` slot ownership rather than `INFO role` ([architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)).

**2.4 Turn blocking waits into requeue-driven steps (M).** The slot-migration wait ([reshard.go:790-810](../internal/controller/reshard.go)) and snapshot wait ([persistence.go:385-401](../internal/controller/persistence.go)) should start the operation, record it in status (or rely on `CLUSTER GETSLOTMIGRATIONS` as the source of truth after an operator restart), and return `RequeueAfter`. Also set controller-runtime's `ReconciliationTimeout` (added in v0.22) as a backstop ([releases](https://github.com/kubernetes-sigs/controller-runtime/releases?page=2)). This frees workers for other clusters and makes progress survive restarts.

**2.5 Restructure `Reconcile` into phases (M).** Introduce a scope struct carrying the CR, base copy, logger, credentials and cluster snapshot. Use an ordered slice of `func(ctx, *scope) (ctrl.Result, error)` phases (config → services → security → workload → cluster topology → rollout → persistence), each owning its conditions, with results merged to the lowest `RequeueAfter`. This removes the `nolint:gocyclo` markers on Reconcile, initCluster, balanceNodes and reconcileStatefulSet. Decide at the same time whether ValkeyGlobal deserves its own controller. It currently has none, and the Valkey reconciler patches its status ([global.go:239-293](../internal/controller/global.go)), which Kubebuilder's "one controller per Kind" guidance argues against ([Kubebuilder good practices](https://github.com/kubernetes-sigs/kubebuilder/blob/master/docs/book/src/reference/good-practices.md)).

Sequencing within Phase 2 matters: 2.1 → 2.2 (non-STS kinds) → 2.3 → 2.4 → 2.2 (StatefulSet) → 2.5. Each step should be its own PR, green against the CI e2e tier.

### Phase 3 closes CI, observability, API-lint and RBAC gaps

These items run in parallel with Phase 2 and have few dependencies.

| # | Change | Rationale / source | Effort |
|---|---|---|---|
| 3.1 | Custom operand metrics: `valkey_cluster_ready`, slots assigned, failovers total (by reason), reshard duration/in-flight, rollout step, last successful reconcile; labels namespace/name only | [Kubebuilder metrics](https://book.kubebuilder.io/reference/metrics); L4 "Deep Insights" ([capability levels](https://sdk.operatorframework.io/docs/overview/operator-capabilities/)) | M |
| 3.2 | Ship a PrometheusRule: reconcile error rate, workqueue depth, cluster not ready > N min | [Kubebuilder metrics reference](https://book.kubebuilder.io/reference/metrics-reference) | S |
| 3.3 | Logging: CAPI conventions (`klog.KObj`, V-levels for per-reconcile chatter, no `Error`+`return err` double-logging); demote the 44 unconditional `Info` calls | [CAPI logging](https://cluster-api.sigs.k8s.io/developer/core/logging) | M |
| 3.4 | Wire kube-api-linter into `make lint` for `api/`; add `govulncheck`, `go test -race`, envtest at oldest+newest supported k8s, kind e2e matrix | [KAL](https://github.com/kubernetes-sigs/kube-api-linter); [CNPG e2e](https://cloudnative-pg.io/docs/1.30/e2e/) | M |
| 3.5 | Fake client + interceptor tests for reconciler error paths (status Conflict, NotFound race, Forbidden) | [interceptor](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/interceptor) | M |
| 3.6 | Operator-upgrade e2e: install last released chart, create CRs, upgrade to HEAD, assert **no unplanned pod restarts** and continued reconciliation | Capability L2 ([Operator SDK](https://sdk.operatorframework.io/docs/overview/operator-capabilities/)) | M |
| 3.7 | Chaos/failure e2e: primary kill, PVC loss, network partition (Chaos Mesh NetworkChaos), with data-integrity asserts | [operator-chaos](https://developers.redhat.com/articles/2026/07/11/testing-operator-reconciliation-with-operator-chaos); [Chaos Mesh action](https://www.pingcap.com/blog/chaos-mesh-action-integrate-chaos-engineering-into-your-ci/) | L |
| 3.8 | Namespace-scoped install mode (`WATCH_NAMESPACE` → `cache.Options.DefaultNamespaces`, Role/RoleBinding per namespace); keep cluster mode default | [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) | M |
| 3.9 | Pause-reconcile annotation (for backup/maintenance) | valkey-io "Pausing reconciliation"; [OT #1822](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1822) | S |
| 3.10 | Record the deployed operand/sidecar version in status or annotations, and gate template-hash-driven restarts across operator upgrades | Capability L2 inference | M |

Item 3.6 deserves emphasis. `cfg.SidecarImage` is injected by ldflags ([cfg/config.go:5-35](../cfg/config.go)), and image is one of the `updateReasons` in the StatefulSet diff. So an operator upgrade that bumps the sidecar image almost certainly rolls every Valkey pod in the fleet at once. This is inferred from the code, not observed. The partitioned rollout keeps each cluster safe, but fleet-wide simultaneous rolls are exactly what an L2 upgrade test should catch.

## Phase 4: the per-node workload decision and Valkey-native safety features

### Issue #437 should adopt per-node single-replica StatefulSets, not direct pods

Issue #437 lists the motivations for moving away from one StatefulSet per cluster: ordinal-only scale-in, the `<name>-surge` StatefulSet workaround, partition stepping one ordinal at a time, and uniform pod and volume templates. It also correctly names **at-most-one identity** as the prerequisite risk ([issue #437](https://github.com/hyperspike/valkey-operator/issues/437)). Two designs answer it, and the evidence favours the official operator's.

Direct pod and PVC management (CNPG) gives the most control, but it requires rebuilding fencing. CNPG does this with an in-pod instance manager that holds a primary lease and fails liveness when renewal stops ([CNPG instance_manager.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/instance_manager.md)). hyperspike's sidecar today is only an exporter plus a chown init, and issue #99 ("Create Sidecar manager") is unstarted. Direct pods would therefore mean building a CNPG-class agent first. It would also make cluster healing depend on operator availability, which valkey-io explicitly rejected ([valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)).

A **`ValkeyNode`-style resource backed by a single-replica StatefulSet** keeps the kubelet's at-most-one guarantee for free and still provides:

- arbitrary-node scale-in
- per-node PVC sizing and resize (recreate a one-pod StatefulSet instead of orphan-deleting the whole cluster's, [GKE docs](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/volume-expansion))
- per-node scheduling (keep primaries off shared hosts and zones)
- surge reduced to "create one more node"

That retires surge.go (671 lines) and most of rollout.go (407 lines). Its documented cost, a pod stuck Terminating on a dead node, is the same failure a StatefulSet already has today, so it is not a regression.

Estimated effort is XL (2–3 months), including:

- a new internal CRD
- a migration path for existing clusters, either adopting existing ordinal pods' PVCs into per-node StatefulSets via orphan delete and recreate, or a blue/green surge-based migration
- the same SSA, builder and protocol layers from Phase 2

That last dependency is why Phase 2 comes first. Do it behind a `spec.workloadModel` field (or operator flag) so both models coexist during migration.

### Borrow valkey-io's safety features independent of #437

Several valkey-io behaviours apply on top of the current StatefulSet model, and most can land before #437:

- **The `initial-sync-complete` readiness gate (M).** It makes the existing `maxUnavailable: 1` PDB ([2861-2900](../internal/controller/valkey_controller.go)) actually protect data during node drains. It needs `patch` on `pods/status`.
- **Guarded takeover (M).** Covered by 0.14 above: a `Degraded/AwaitingManualTakeover` condition plus a resourceVersion-checked annotation for persistent shards without quorum.
- **`shutdown-on-sigterm failover` on Valkey ≥ 9.0 (S–M).** It complements or replaces `prestop.sh`, which also avoids OT's Istio preStop failure ([OT #2000](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/2000)) and matters given open issue #458 on Istio. Derive `terminationGracePeriodSeconds` from `cluster-manual-failover-timeout` plus headroom.
- **Internal ACL users and two-phase password rotation (L).** Separate `_operator`/`_replication`/`_exporter` users, which removes the single shared password that 0.9 only hides.
- **mTLS (M–L).** Optional client-cert auth with certificate-to-ACL-user mapping, closing the `@TODO mtls auth` at 1884 and `tls-auth-clients no` ([scripts/valkey.conf:191-199](../internal/controller/scripts/valkey.conf)).
- **Hostname announce (M).** Use it with TLS SANs that cover pod FQDNs. The current TLS `ServerName: valkey.Name` plus IP announce is the combination valkey-io flags with `TLSEndpointWarning`.
- **The live-config allowlist (S).** Apply via CONFIG SET without rolling pods. hyperspike already does this for persistence mode, so the pattern exists.

Backups are the one area where **no Valkey operator, official or otherwise, has a credible answer** ([Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)). A Backup/ScheduledBackup CRD would need per-shard BGSAVE on replicas, an object-store upload, and a recorded slot map so restore can rebuild topology. It is an L/XL differentiator, and it is the clearest path to Capability Level 3 ([Operator SDK](https://sdk.operatorframework.io/docs/overview/operator-capabilities/)).

### Decisions the maintainer must make

| Decision | Options | Recommendation |
|---|---|---|
| Cache vs RBAC (#404) | Keep uncached reads (works with partial RBAC, high API load, no child watches) vs label-scoped cached informers + `Owns()` | Label-scoped cache; document the RBAC requirement; offer namespace-scoped mode for restricted tenants |
| Status migration | Hard switch to conditions vs dual-write `status.ready` + `Ready` condition for N releases | Dual-write for two minor releases, then drop the bool. Ratcheting makes later tightening safe ([CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)) |
| API versioning | Additive changes in `v1` vs introducing `v2` (hub/spoke + conversion webhook + cert-manager dependency) | Stay additive in `v1`; reserve `v2` for #437 if it reshapes the spec. Use SVM (GA in 1.37) for storage migration |
| #437 workload model | Status quo; per-node single-replica STS; direct pods + in-pod agent | Per-node single-replica STS, behind a spec field, after Phase 2 |
| Automatic TAKEOVER | Allow on timer vs require human approval for persistent data | Require approval when persistence ≠ none; allow for cache-only clusters |
| CRD install path | Operator self-install (current) vs chart/OLM-only | Keep self-install (it solves Helm's no-upgrade limitation) but add a `--install-crds=false` path in chart values for GitOps shops that manage CRDs centrally |
| Sidecar ambition (#99) | Exporter only vs instance-manager agent | Keep exporter-only unless direct pods are chosen; revisit for backup streaming |
| Topology scope | Cluster + standalone only vs adding replication/Sentinel-style HA | If added, use operator-driven failover, not Sentinel. OT's Sentinel bug history is the cautionary tale ([OT issues](https://github.com/OT-CONTAINER-KIT/redis-operator/issues)) |

## Conclusion

The audit corrects a natural assumption: the size of `valkey_controller.go` is not the main risk in this codebase. The larger risk is that the Kubernetes-facing contracts don't tell the truth. Status cannot say whether it is current, and full-replace updates fight other writers. Leader election is off, and the logic most likely to lose data runs untested in CI. hyperspike's Valkey-level engineering (atomic slot migration, failover-first rollouts, persistence switching, multi-cluster homing) is ahead of most of its peers, and it deserves a Kubernetes layer of the same quality. Phases 0 and 1 deliver that for roughly a month of work and no architectural commitment.

The second takeaway concerns competition. The official valkey-io operator is still `v1alpha1` and cluster-only, but it has already documented the safety rules a production Valkey operator needs: sync-gated readiness, guarded takeover, slot-ownership roles, dual-password rotation, and per-node singleton StatefulSets. hyperspike can adopt those rules incrementally on its existing StatefulSet model. That makes #437 a migration of an already-safe system rather than a rewrite done to get safety. The two features no Valkey operator yet offers, backups and multi-cluster homing, are where hyperspike can differentiate. It already has the second.
