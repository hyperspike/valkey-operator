# Kubernetes Operator Best Practices: API Design, Admission, Security, Lifecycle/Packaging (audit notes, Dec 2026)

Note on currency: the kubernetes.io CRD task page version switcher lists v1.33 through v1.37, so v1.37 (Aug 2026) is the current release ([k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/); [v1.37 SVM blog, 2026-08-31](https://kubernetes.io/blog/2026/08/31/kubernetes-v1-37-storage-version-migration-ga/)).

## CRD API design per Kubernetes API conventions (spec/status, optional/required, defaults, enums, pointers, immutability, markers, CEL vs webhooks vs VAP)

### Takeaway
Follow the upstream API conventions strictly: every field explicitly `+optional` or `+required`, defaults only on optional fields, string CamelCase enums instead of bools, int32/int64 only, no floats, and a status subresource with standard Conditions plus observedGeneration. For CRDs, put validation and defaulting in the OpenAPI schema and CEL (`x-kubernetes-validations`). Upstream explicitly says not to use webhooks for CR spec validation or defaulting. Keep webhooks for logic that needs external state.

### Cited Findings
**Spec vs status / conditions**
- `spec` is desired state and `status` is observed state. PUT/POST must ignore `status`, and status is written through the `/status` subresource. Behavior is level-based. Objects with spec/status should have no other top-level fields. Spec and status should have separate authz scopes. Large or fast-changing status data belongs in separate objects — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- Conditions are a list treated as a map keyed by `type` (`listType=map`, `listMapKey=type`). `type` is PascalCase and names an observed state (an adjective or past-tense verb, not "Deploying"). `status` is True/False/Unknown. Each condition carries `observedGeneration`, an RFC3339 `lastTransitionTime`, a required one-word CamelCase `reason`, and a `message`. Controllers should set conditions on first visit, even as Unknown, and provide a summary condition such as `Ready`. `phase` is deprecated in favor of conditions — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- `status.observedGeneration` compared with `metadata.generation` tells clients whether status reflects the current spec — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- Mutating webhooks should not modify or default `.status`. Set the initial status in the controller and enable the `/status` subresource — [Kubebuilder book: admission webhook](https://book.kubebuilder.io/reference/admission-webhook)

**Optional/required, pointers, defaults**
- Every field is either optional (`+optional` + `omitempty`) or required (`+required`). Defaults may only be set on optional fields — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- Use a pointer when the zero value is a valid user choice. Bools should be pointers with omitempty. Use `*map`/`*[]T` only when unset must differ from empty. Required structs use `omitzero`. In CRDs, pointers are often unnecessary when the zero value is invalid, because schema validation rejects it. Avoid `+nullable` because it conflicts with JSON merge patch — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- There are three defaulting mechanisms: static (`+default=`, version-specific, must not depend on external state), admission-controlled, and controller-assigned (late initialization). Defaulting may only fill unset fields and never overrides user values. Watch for PUT with version skew when defaults differ between versions — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- Schema `default` (apiextensions v1) is applied in three places: on incoming requests, on reads from etcd (not written back until the next update), and after mutating webhooks. Non-leaf defaults are pruned and must validate. A field with `nullable: true` keeps null and is not defaulted — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)

**Types / enums / naming**
- Enums are CamelCase string type aliases (acronyms upper-case, e.g. `ClientIP`), never numeric. Think twice before adding bools and prefer extensible string policies. Integers are `int32`/`int64` only (prefer int32), with no unsigned types. int64 values must stay within ±2^53. Avoid floats and never use them in spec — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- Reference fields use the `Ref`/`Refs` suffix. Put units in field names (`leaseDurationSeconds`) and represent durations as integers. Use lists of named subobjects rather than maps, except for labels/selectors/annotations/data. Keep references in the same namespace. Controllers must validate referenced values before using them in API paths, and must not copy data from referenced objects into referrers or events, which can escalate privilege — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)

**CEL validation (`x-kubernetes-validations`)**
- CRD CEL validation has been stable since v1.29 and requires a structural schema. `self` is bound to the scoped node. Rules are type-checked when the CRD is written. Rules cannot reach other objects. Root-scoped rules can see spec, status, apiVersion, kind, metadata.name and generateName — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- Cost budget: rule cost is estimated at write time and also limited at runtime. Set `maxItems`/`maxProperties`/`maxLength` on anything a rule iterates over, and avoid nested `all()` over lists — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- Immutability and transitions: any rule referencing `oldSelf` is a transition rule. Transition rules run only on update when both old and new values exist, are allowed only on correlatable schema parts (not beneath `set`/`atomic` lists; `map` lists are fine), and are never ratcheted. The common immutable-field idiom is `self == oldSelf` (an inference from these semantics) — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- `optionalOldSelf: true` (stable in v1.33) makes the rule also run on create, with `oldSelf` typed as Optional. Use it to tighten constraints while grandfathering existing values — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- `messageExpression` builds dynamic error text (use `string()` casts) and falls back to `message`. `reason` can be FieldValueInvalid (default), FieldValueForbidden, FieldValueRequired or FieldValueDuplicate, and sets the HTTP status. `fieldPath` is a relative path with no numeric indexing — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- Validation ratcheting is stable since v1.33 and applies to all CRDs from v1.30 (the `CRDValidationRatcheting` gate was needed before that). An update is accepted when the invalid parts are unchanged. Not ratcheted: allOf/oneOf/anyOf/not, transition rules, changes to listType/listMapKeys, changes to `required`, added/removed/renamed properties, and removing additionalProperties — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- `selectableFields` (stable in v1.32, gate `CustomResourceFieldSelectors` on by default since v1.31) enables `--field-selector` on CR fields — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)

**CEL vs webhooks vs admission policies**
- Upstream says: "If you use CustomResourceDefinitions, don't use admission webhooks to validate values in CustomResource specifications or to set default values for fields". Use OpenAPI schema validation and `default` instead. The project "recommends that you use CEL-based admission control when possible": VAP for simple validation, MAP for simple mutation, and webhooks only for complex logic or external API calls — [Admission webhook good practices](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/)
- ValidatingAdmissionPolicy has been stable since v1.30. It is made of a policy, an optional param resource (`paramKind`) and a binding. `validationActions` is Deny/Warn/Audit (do not combine Deny with Warn). `failurePolicy` defaults to Fail. Names ending `.static.k8s.io` are reserved for manifest-based admission — [VAP docs](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- MutatingAdmissionPolicy is v1/GA in v1.36 and enabled by default — [MAP docs](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy); [EKS 1.36 announcement](https://builder.aws.com/content/3F7xMMfym9HPoYxY8aYz7dMkY2w/amazon-eks-and-amazon-eks-distro-now-support-kubernetes-136)
- Declarative Validation (`+k8s:` markers and validation-gen) went GA in v1.36. It covers built-in/native types, not CRDs — [k8s blog 2026-05-05](https://kubernetes.io/blog/2026/05/05/kubernetes-v1-36-declarative-validation-ga/) (I read only the intro. That it does not apply to CRDs is my inference.)

**Linting: kube-api-linter (KAL)**
- KAL is a golangci-lint v2 plugin (built as a `.so` module plugin, via `golangci-lint custom`, or as a standalone binary). There are no tagged releases yet, so it is consumed by pseudo-version — [kube-api-linter repo](https://github.com/kubernetes-sigs/kube-api-linter)
- Linters: arrayofstruct, commentstart, conditions, conflictingmarkers, defaultorrequired, defaults, dependenttags, duplicatemarkers, forbiddenmarkers, integers, jsontags, maxlength (CRD), minlength (CRD), namingconventions, nobools, nodurations, nofloats, nomaps, nonpointerstructs, nonullable, nophase, noreferences (use Ref/Refs), notimestamp (use Time), optionalfields, optionalorrequired, preferredmarkers, requiredfields, ssatags (listType markers for SSA), statusoptional, statussubresource, uniquemarkers — [KAL linters.md](https://github.com/kubernetes-sigs/kube-api-linter/blob/main/docs/linters.md)

### Inferences
- Audit checklist for each API field: explicit optional/required marker; `omitempty`/`omitzero`; no bool, float or `int`; `maxLength`/`maxItems` set wherever CEL iterates; `+listType` on every slice; enums declared via `+kubebuilder:validation:Enum`; immutables enforced with `self == oldSelf` CEL; `+kubebuilder:subresource:status`; Conditions use `metav1.Condition` with listType=map.
- Wiring KAL into `make lint` is the cheapest way to enforce most of the above mechanically.
- Ratcheting (all CRDs from v1.30) means a later release can add stricter schema/CEL rules without breaking updates to old objects, unless the rules are transition rules or structural changes.

### Gaps
- I could not confirm current controller-gen-specific options (e.g. `crd:maxDescLen`, `generateEmbeddedObjectMeta`, `allowDangerousTypes`) from a primary source in this session.
- I did not get a full read of CRD-related changes in the v1.35/1.36/1.37 changelogs. Only the items cited above were verified.

## API versioning: alpha → beta → v1, storage versions, conversion webhooks, hub/spoke, storage version migration

### Takeaway
Use controller-runtime's hub-and-spoke conversion (one hub, which is usually the storage version, and every other version converts to and from it) served by a conversion webhook. Conversions must round-trip. After changing the storage version, migrate stored objects. In v1.37 the in-tree StorageVersionMigration API is GA and enabled by default.

### Cited Findings
- Exactly one CRD version may have `storage: true`, and each version has a `served` flag — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
- Hub and spoke: one version is the hub and each spoke converts only to and from it. Spoke-to-spoke conversion goes through the hub. CRDs have no built-in conversions, so the API server calls a webhook that controller-runtime implements — [Kubebuilder conversion concepts](https://book.kubebuilder.io/multiversion-tutorial/conversion-concepts)
- Storage Version Migration: beta in v1.35 (`storagemigration.k8s.io/v1beta1`; the docs say disabled by default while the 1.35 release blog says enabled, which conflicts). It is GA (`storagemigration.k8s.io/v1`) and enabled by default in every v1.37 cluster. The group was renamed from migration.k8s.io to avoid clashing with the out-of-tree migrator. It works for CRDs, and completion can be waited on with `kubectl wait --for=condition=Succeeded` — [SVM task](https://www.kubernetes.io/docs/tasks/manage-kubernetes-objects/storage-version-migration/); [v1.35 release blog](https://kubernetes.io/blog/2025/12/17/kubernetes-v1-35-release); [KEP-4192](https://www.k8s.dev/resources/keps/4192/); [v1.37 blog](https://kubernetes.io/blog/2026/08/31/kubernetes-v1-37-storage-version-migration-ga/)
- Defaults are applied per request version and per storage version, which is why version-specific defaults combined with PUT version skew are a hazard — [k8s CRD docs](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/); [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)
- OLM v1 runs a CRD upgrade safety preflight that blocks backward-incompatible CRD changes (`install.preflight.crdUpgradeSafety.enforcement: Strict|None`) — [OKD 4.20 docs](https://docs.okd.io/4.20/extensions/ce/crd-upgrade-safety.html); [operator-controller API](https://pkg.go.dev/github.com/operator-framework/operator-controller/api/v1)

### Inferences
- Graduation checklist: (1) add the new version as served but not storage, with the hub in the storage version; (2) implement `Hub()` and `ConvertTo`/`ConvertFrom`, with round-trip fuzz tests that store lossy fields in annotations; (3) flip storage; (4) run a StorageVersionMigration, or an equivalent no-op update of every object; (5) remove the old version from `status.storedVersions`; (6) only then stop serving and remove the old version.
- A single-version CRD (e.g. only v1beta1) needs no conversion webhook. Adding a second version brings in a webhook with cert-manager or equivalent TLS, so plan for it.

### Gaps
- I could not fetch the Kubebuilder page that shows exact `Hub()`/`Convertible` signatures and the `+kubebuilder:storageversion` marker. These are standard, but I have not re-verified them this session.

## Webhooks: cert management, failurePolicy, defaulting vs CEL defaults, CustomValidator/CustomDefaulter

### Takeaway
If you keep webhooks, use cert-manager cainjector (or a self-bootstrapping Secret) for the `caBundle`. Keep failurePolicy, timeouts, matchConditions and namespace exclusions tight. Use controller-runtime's typed validator/defaulter interfaces, not the removed `admission.Validator`/`Defaulter`. Prefer schema `default` and CEL over webhook defaulting and validation for CRDs.

### Cited Findings
- cainjector fills `caBundle` on Validating/MutatingWebhookConfiguration, on CRDs (conversion webhook) and on APIService. Choose one annotation: `cert-manager.io/inject-ca-from: ns/certificate`, `cert-manager.io/inject-ca-from-secret` (the Secret also needs `cert-manager.io/allow-direct-injection: "true"`; this works without cert-manager CRDs, and cert-manager uses it to bootstrap itself), or `inject-apiserver-ca` (needs the cluster CA key and manual rotation) — [cert-manager CA injector](https://cert-manager.io/docs/concepts/ca-injector/)
- Validating webhooks run after all mutating webhooks. kubebuilder's `--defaulting-path`/`--validation-path` require controller-runtime v0.21+ — [Kubebuilder admission webhook](https://book.kubebuilder.io/reference/admission-webhook)
- `admission.Validator`/`Defaulter` were deprecated in favor of `CustomValidator`/`CustomDefaulter` (deprecated as of v0.17) and removed later (reported as v0.20) — [CR commit](https://redirect.github.com/kubernetes-sigs/controller-runtime/commit/1c704b9d5228aa8042c94244e92e8438e1517354); [kubebuilder PR 3749](https://redirect.github.com/kubernetes-sigs/kubebuilder/pull/3749); [removal commit](https://scriptagc.wasmer.app/https_GitHub_com/kubernetes-sigs/controller-runtime/commit/896f6ded750155f9ecfdf4d8e10a26fc3fb78384); [Red Hat Jira SPLAT-2518](https://issues.redhat.com/browse/SPLAT-2518)
- controller-runtime PR #3360 adds generic `Validator[T]`/`Defaulter[T]`, makes `WebhookManagedBy` generic, deprecates `CustomValidator`/`CustomDefaulter`, and adds `WithAdmissionValidator` — [PR 3360 mirror](https://scriptagc.wasmer.app/https_togithub_com/kubernetes-sigs/controller-runtime/pull/3360). I did not confirm which release shipped it or its final naming, and pkg.go.dev still shows `WithValidator(admission.CustomValidator)` — [builder pkg](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/builder)
- Validator interfaces have returned `admission.Warnings` since v0.15 — [CR PR 2014](https://github.com/kubernetes-sigs/controller-runtime/pull/2014)
- Upstream good practices: prefer CEL. Do not use webhooks for CR validation or defaulting. Webhooks are hard to test at scale and can break across releases — [Admission webhook good practices](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/)

### Inferences
- Webhook audit items: `sideEffects: None`; small `timeoutSeconds`; `matchConditions` to narrow scope; exclude kube-system and the operator's own namespace so the operator cannot deadlock itself; at least 2 replicas plus a PDB if failurePolicy is Fail; idempotent mutation; TLS rotation. These came from the fetch model's general guidance on the truncated part of the good-practices page and should be verified on the full page.
- If the only reason the operator runs webhooks is defaulting plus simple validation, moving to schema defaults and CEL removes the cert-manager dependency and an availability risk.
- Because the generic Validator[T] API may churn, pin the controller-runtime version and track its release notes when upgrading.

### Gaps
- Exact controller-runtime release (v0.22–v0.23?) and final API names for the generic validator/defaulter were not verified.

## RBAC least privilege, scope, secrets, Pod Security Standards, NetworkPolicies, signing/SBOM/supply chain

### Takeaway
Scope RBAC as narrowly as the design allows: prefer RoleBindings, use no wildcards, and remember that list/watch on Secrets equals read. Treat create on pods/workloads as access to everything in the namespace. Run both the operator and its operand pods under the Restricted Pod Security Standard.

### Cited Findings
- Prefer RoleBindings over ClusterRoleBindings and avoid wildcards, which also cover future resources. Avoid cluster-admin and system:masters. Set `automountServiceAccountToken: false` where the API isn't needed. Audit periodically — [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- Escalation risks: get/list/watch on Secrets reveals their contents, and list returns every Secret's data. Creating pods/workloads grants implicit access to namespace Secrets/ConfigMaps/PVs and to any ServiceAccount. Creating PVs allows hostPath. Further risks are nodes/proxy, the `escalate`/`bind`/`impersonate` verbs, CSR signing, `serviceaccounts/token`, modifying webhook configurations, and modifying namespace labels (which defeats PSA) — [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- Restricted PSS adds the following on top of Baseline: volumes limited to configMap/csi/downwardAPI/emptyDir/ephemeral/persistentVolumeClaim/projected/secret; `allowPrivilegeEscalation: false`; `runAsNonRoot: true`; runAsUser not 0; seccomp RuntimeDefault or Localhost; capabilities drop ALL and add only NET_BIND_SERVICE. Baseline forbids host namespaces, privileged, hostPath, hostPort, and Unconfined seccomp. Enforce with the namespace label `pod-security.kubernetes.io/enforce=restricted` — [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) (the Restricted table came from the fetch model's summary of the truncated page and should be re-checked)
- Controllers must not copy data from referenced objects (e.g. Secrets) into referrers or events — [API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)

### Inferences
- An operator that creates StatefulSets/Pods effectively holds every power in those namespaces. A cluster-wide watch combined with cluster-wide create on workloads approaches cluster-admin. A namespace-scoped install mode (Role/RoleBinding per watched namespace, with a cache restricted via `cache.Options.DefaultNamespaces`) is the least-privilege option.
- For Secrets, restrict the controller's informer cache with a label selector, or use direct uncached GETs, so it does not list/watch every Secret cluster-wide.
- Audit `config/rbac/role.yaml` (generated from `+kubebuilder:rbac` markers) for wildcards and unused verbs, plus `config/default` for the metrics auth proxy/filter.
- Operand pods must also pass Restricted. Valkey runs fine as non-root with drop ALL and RuntimeDefault, but init containers that sysctl/chown will break this.
- NetworkPolicies: ship a default-deny policy for the operator (allow egress to the API server, ingress only to metrics/webhook ports) and optionally per-operand policies. I did not source this in this session.
- Supply chain: sign images and charts with cosign (keyless/OIDC), attach SBOM and SLSA provenance attestations, and pin base images by digest. These are general practice, not sourced in this session.

### Gaps
- No primary source fetched for NetworkPolicy guidance for operators, Sigstore/cosign/SLSA/SBOM practices, or the CNCF TAG App Delivery Operator White Paper (it was not reached within the tool budget).

## Packaging and upgrades: Helm vs kustomize vs OLM, CRDs in Helm, capability levels, operand upgrades

### Takeaway
Helm's `crds/` directory installs CRDs but never upgrades or deletes them, so operator charts need another CRD upgrade path (a templated CRD, a separate CRD chart, or a documented `kubectl apply --server-side`). Capability Level 2 ("Seamless Upgrades") requires that an operator upgrade reconciles existing CRs, handles operands created by older operator versions, and reports downtime or unsupported versions in status.

### Cited Findings
- Helm `crds/`: not templated, installed on `helm install`, skipped with a warning if the CRD already exists, never upgraded or deleted (a deliberate choice to avoid data loss), and no `--dry-run` support. The alternative is a separate CRD chart. The current docs are for Helm 4.x and the CRD guidance is unchanged — [Helm CRD best practices](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/)
- Capability levels: L1 Basic Install (provision, report readiness in status, reconcile spec changes). L2 Seamless Upgrades (an operator upgrade brings every CR to its desired state, which can upgrade the operand; handles operands from older operator versions; non-disruptive; downtime or unsupported versions shown in status). L3 Full Lifecycle (backup/restore, failover, member add/remove, probes, PDBs, requests/limits). L4 Deep Insights (operator and operand metrics, alerts with SOPs, events, RED). L5 Auto Pilot (autoscale, auto-heal, auto-tune, anomaly detection) — [Operator SDK capability levels](https://sdk.operatorframework.io/docs/overview/operator-capabilities/)
- OLM v1 (operator-controller `ClusterExtension`, API v1) supports registry+v1 bundles and runs CRD upgrade-safety preflight checks. GA timing differs by source: Tech Preview in OCP 4.17, GA per a Red Hat 2025 article. A user report says the safety check blocked additive changes (OCPBUGS-60693, unverified) — [Red Hat Developers](https://developers.redhat.com/index%2ephp/articles/2025/06/02/manage-operators-clusterextensions-olm-v1); [OKD docs](https://docs.okd.io/4.20/extensions/ce/crd-upgrade-safety.html); [OCPBUGS-60693](https://issues.redhat.com/browse/OCPBUGS-60693)

### Inferences
- Audit the Helm chart for how CRDs reach an existing install on upgrade. If they live in `crds/`, upgrades silently ship stale schemas, so either template them (with `helm.sh/resource-policy: keep` to avoid deletion) or document a separate CRD step. Release notes should call out any CRD schema change.
- For multi-version compatibility, the operator should record the operand version it deployed (e.g. in status or an annotation) and gate rolling restarts on operator upgrades, so a new operator image does not roll every Valkey pod at once. Template changes (hash annotations) trigger fleet-wide restarts.
- Kustomize (`config/default`) and Helm should be generated from one source (e.g. kubebuilder's helm plugin or a generation script) to prevent RBAC/CRD drift between the two.

### Gaps
- I did not fetch Kubebuilder's Helm chart plugin (`helm/v1-alpha` or v2) docs or OLM v1 upstream GA release notes.
- I found no authoritative source on best-practice operand-upgrade orchestration beyond the capability-level text.
