# Testing and Observability for Go / controller-runtime Operators (audit notes, Dec 2026)

Version context: controller-runtime latest is v0.25.3 (16 Nov 2026), which is on the k8s.io v1.37 libraries. v0.24 is on v1.36 and v0.23 is on v1.35 — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases)

## Unit testing reconcilers (fake client, interceptors, table-driven tests, pure desired-state builders)

### Takeaway
Upstream guidance is layered. Pure functions such as desired-state builders get no client at all. Reconciler logic that does not need a real API server gets the fake client, with interceptors for error injection. Anything that touches webhooks, SSA, watches, CRD schemas, resourceVersion or caches goes to envtest. The fake client's own package docs say to prefer envtest "when in doubt".

### Cited Findings
- The fake client package doc says: "When in doubt, it's almost always better not to use this package and instead use envtest.Environment with a real client and API server." — [pkg.go.dev fake](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/fake)
- Documented limitations of the fake client — [pkg.go.dev fake](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/fake):
  - partial subresource support, with problems when a reconcile updates metadata and status together
  - no OpenAPI validation
  - `Generation` and `ResourceVersion` do not behave properly, so Patch and Update calls can fail or give false positives
  - The doc text also says errors cannot be injected. The separate interceptor package now covers that case (see below), so this part of the text appears stale.
- Fake client builder options — [pkg.go.dev fake](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/fake):
  - `WithStatusSubresource` makes Update and Patch leave status alone, as a real API server does
  - `WithReturnManagedFields` and `WithTypeConverters` are for SSA. The docs recommend supplying type converters for your own types because the default deduced converter may not match API server behavior.
  - `WithIndex` and `AddIndex` add field indexes
  - `WithGlobalResourceVersionCounter` mimics the API server's global resourceVersion. It is off by default.
- Recent fake client changes — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases):
  - v0.25.0: global ResourceVersion counter option, and scale subresource support for Apply
  - v0.24.0: SSA status-patch fixes, and GenerateName retries on AlreadyExists
  - v0.23.x: a large number of Apply/SSA bug fixes
- Interceptor package:
  - `interceptor.NewClient(client.WithWatch, interceptor.Funcs)` wraps a client.
  - `Funcs` can override `Get`, `List`, `Create`, `Delete`, `DeleteAllOf`, `Update`, `Patch`, `Apply`, `Watch`, `SubResource`, `SubResourceGet`, `SubResourceCreate`, `SubResourceUpdate`, `SubResourcePatch` and `SubResourceApply`. Any nil func passes through to the wrapped client.
  - [pkg.go.dev interceptor](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/client/interceptor)
- v0.25.0 fixed an AddIndex panic when the fake client is wrapped by an interceptor — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases)
- Cluster API testing guide — [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing):
  - "Use no client for pure functions." Use envtest "only for behaviour that needs a real API server."
  - Fakeclient is for reconciler logic. It "doesn't handle resourceVersion/uid properly, skips webhooks, has no informer cache, doesn't support cache indexes."
  - Use envtest for webhooks, SSA, watches, CRD schemas and controller interactions.
  - "Don't re-test edge cases of lower-level functions that have their own tests."
  - Unit tests are structural (input to output, error conditions). Integration tests are driven by user stories.
- CAPI's style for unit and integration tests — [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing):
  - plain `go test` with Gomega: `g := NewWithT(t)` in each test and each `t.Run`
  - `BeComparableTo` for structs and objects
  - Ginkgo is used for e2e only, and the Ginkgo `DescribeTable` DSL is not allowed

### Inferences
- Audit checklist items:
  - Builder functions are pure (CR in, objects out) and table-tested with no client. Examples are a StatefulSet or ConfigMap builder that takes a CR and returns objects.
  - Reconciler error paths are tested with `fake.NewClientBuilder().WithInterceptorFuncs(...)` or `interceptor.NewClient`. Typical cases are a Conflict on status update, a NotFound race, and a Forbidden error.
  - `WithStatusSubresource` is set for every CRD that has a status subresource.
  - Any SSA logic is tested in envtest rather than with the fake client.
- I saw the builder method `WithInterceptorFuncs` in my background knowledge of the API. The fetched interceptor page did not mention it, so confirm the name in the fake package godoc.

### Gaps
- I did not find an official benchmark or recommendation on what share of tests should be unit, envtest or e2e.

## envtest patterns (Ginkgo vs std testing, setup-envtest, webhooks)

### Takeaway
envtest runs a real kube-apiserver and etcd with no built-in controllers. It is the right layer for CRD schema/CEL validation, webhooks, SSA and watch behavior. Pin `ENVTEST_K8S_VERSION` and download binaries with setup-envtest. The Kubebuilder scaffold uses Ginkgo, while CAPI deliberately uses plain `go test` with Gomega for envtest. Either is accepted.

### Cited Findings
- setup-envtest — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest):
  - `make envtest` installs `setup-envtest` into `./bin`, and `setup-envtest use 1.31.0` fetches a specific version
  - the version passed must match `ENVTEST_K8S_VERSION`
  - `-i` or `ENVTEST_INSTALLED_ONLY` gives an offline or air-gapped mode
- envtest environment variables — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest):
  - `KUBEBUILDER_ASSETS`
  - `TEST_ASSET_KUBE_APISERVER`, `TEST_ASSET_ETCD`, `TEST_ASSET_KUBECTL`
  - `USE_EXISTING_CLUSTER`
  - `KUBEBUILDER_CONTROLPLANE_START_TIMEOUT` and `KUBEBUILDER_CONTROLPLANE_STOP_TIMEOUT`
  - `KUBEBUILDER_ATTACH_CONTROL_PLANE_OUTPUT=true`, for debugging
- To add API server flags, copy `envtest.DefaultKubeAPIServerFlags` and set `KubeAPIServerFlags` — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest)
- envtest limitations — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest):
  - "no built-in controllers run", so there is no garbage collection; assert OwnerReferences instead of deletion
  - namespaces stay stuck in Terminating, so use a unique namespace per test
  - metrics and cert-manager are better tested in e2e
- Webhooks are tested through `envtest.WebhookInstallOptions`. The Kubebuilder page only points to it — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest)
- Recent envtest changes — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases):
  - v0.23.0: envtest respects pre-configured binary paths, and setup-envtest picks the newest Kubernetes by default
  - v0.24.0: envtest stops the whole process group
  - v0.25.3: setup-envtest keeps its directories writable
- Breaking webhook change in v0.23.0: webhooks use generics. `WebhookManagedBy(mgr, &appsv1.Deployment{})` replaces `.For(...)`, and handlers take concrete types — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases)
- CAPI flake rules for envtest — [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing):
  - "Never use `time.Sleep`". Use `Eventually(func(g Gomega){...})` and `Consistently`.
  - create-and-wait or delete-and-wait, because the cache lags
  - a namespace per test
  - "Don't call `t.Parallel()` unless the package already does; many tests share a single envtest"

### Inferences
- Audit checklist items:
  - envtest version is pinned and matches the oldest or newest supported k8s
  - CRDs load from `config/crd/bases`, so CEL/OpenAPI validation is exercised
  - webhook tests run through `WebhookInstallOptions` pointing at `config/webhook`
  - every async assertion uses `Eventually`
  - each test gets its own namespace

### Gaps
- No primary source gave a full example of envtest webhook tests in the v0.23+ generic-webhook style.

## E2E (kind, chainsaw vs kuttl vs Ginkgo, chaos, upgrade tests, parallelism and flakes)

### Takeaway
Mature operators (CNPG, CAPI) run Ginkgo-based e2e on kind in GitHub Actions across a k8s version matrix. They use labels to select tiers (PR-blocking vs full, upgrade). Chainsaw is the de facto declarative YAML successor to kuttl; Kyverno's own kuttl fork is unmaintained. Chaos testing should check the operator's reconciliation back to desired state, not only that pods restart. Upgrade tests (old operator to new operator, and operand version upgrades) are a standard category.

### Cited Findings
- CNPG e2e setup — [CNPG e2e 1.30](https://cloudnative-pg.io/docs/1.30/e2e/):
  - each test cluster is "created using kind, run on the GitHub Actions platform"
  - "Kubernetes versions 1.31 through 1.37, and PostgreSQL versions 15 through 19, are tested for each commit"
  - The page does not say whether every combination is tested.
- CNPG e2e categories include — [CNPG e2e 1.30](https://cloudnative-pg.io/docs/1.30/e2e/):
  - self-healing: failover, switchover, and corrupted or deleted PVCs, with timing targets
  - operator pod deletion and eviction, operator upgrade, operator HA
  - observability: metrics and JSON logging
  - backup and restore, and major-version upgrade
- CNPG tests use Ginkgo labels, including an `upgrade` label, and an importance level compared against a depth setting to select tiers — [pkg.go.dev CNPG tests](https://pkg.go.dev/github.com/cloudnative-pg/cloudnative-pg@v1.28.0-rc2/tests), [pkg.go.dev CNPG tests rc1](https://pkg.go.dev/github.com/cloudnative-pg/cloudnative-pg@v1.28.0-rc1/tests)
- CAPI e2e — [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing):
  - uses Ginkgo and the CAPI test framework
  - `GINKGO_LABEL_FILTER` selects tiers such as `PR-Blocking`, `K8s-Upgrade`, `Conformance` and `ClusterClass`, and supports negation (`!K8s-Upgrade`)
  - parallelism is set by `GINKGO_NODES`, which defaults to 1
- Chainsaw (Kyverno) — [Chainsaw docs](https://kyverno.github.io/chainsaw/latest/):
  - declarative YAML tests
  - steps with try/catch/finally/cleanup
  - JMESPath assertions, including `x_k8s_get` and `x_k8s_list`
  - bindings and templating, multi-cluster support, and JUnit reports
  - concurrency control and sharding
  - a `chainsaw migrate kuttl` command, and testimonials that it "replaced Kuttl"
- kuttl status:
  - Kyverno's fork `kyverno/kuttl` says "This project is no longer maintained... switched to chainsaw" — [pkg.go.dev kyverno/kuttl](https://beta.pkg.go.dev/github.com/kyverno/kuttl)
  - Upstream `kudobuilder/kuttl` appears still active. A secondary aggregator lists v0.26.0 on 2026-05-11, which I did not verify against the repo — [dev.co](https://dev.co/testing/open-source/kuttl), [GitHub kudobuilder/kuttl](https://github.com/kudobuilder/kuttl)
- Chaos testing:
  - A July 2026 Red Hat article introduces "operator-chaos", a Go framework with 20 failure-injection types and modes from black-box CLI to per-action client interceptors. The article argues that "Killing pods and watching them restart only tests the Kubernetes deployment controller. It tells you nothing about whether your operator will restore its full desired state." — [Red Hat Developers](https://developers.redhat.com/articles/2026/07/11/testing-operator-reconciliation-with-operator-chaos)
  - Chaos Mesh is a CNCF incubating project with CRD-defined faults (PodChaos, NetworkChaos, IOChaos, TimeChaos, StressChaos). `chaos-mesh-action` runs it on kind in GitHub Actions. tidb-operator used it to check that the operator keeps working when its pods are randomly killed — [PingCAP blog](https://www.pingcap.com/blog/chaos-mesh-action-integrate-chaos-engineering-into-your-ci/)
- Kubebuilder says metrics and cert-manager should be covered in e2e rather than envtest. It also recommends adding e2e tests that verify the secured metrics endpoint after removing kube-rbac-proxy — [kubebuilder envtest](https://book.kubebuilder.io/reference/envtest), [kubebuilder discussion #3907](https://github.com/kubernetes-sigs/kubebuilder/discussions/3907)

### Inferences
- For a stateful operator such as a Valkey operator, the audit checklist should include:
  1. kind-based Ginkgo or chainsaw e2e run on PRs, with a fast PR-blocking label tier and a nightly full tier.
  2. A k8s matrix covering at least the oldest and newest supported minors. CNPG tests 7 minors.
  3. An operator upgrade test: install the last released chart or manifests, create CRs, upgrade to the HEAD image, and assert no unexpected operand restarts and that the CRs still reconcile.
  4. An operand version upgrade test.
  5. Failure injection beyond pod-kill: primary or master failover, PVC loss, network partition (Chaos Mesh NetworkChaos), and API errors injected through interceptors. Each case asserts data integrity and convergence.
  6. Flake controls: no sleeps, `Eventually` with generous timeouts, a namespace per spec, collecting logs and resource dumps on failure, and `ginkgo --label-filter`.
- Chainsaw fits declarative CR-to-status assertions well. Ginkgo fits better where tests need Go logic, such as data-plane checks with a Valkey client or failover timing.

### Gaps
- I did not retrieve CAPI's clusterctl-upgrade test docs or CNPG's exact upgrade workflow files.
- operator-chaos claims have no independent validation yet; the article is part 1 of a 2-part series.
- I found no primary source comparing the flake rates of chainsaw and Ginkgo.

## Golden/snapshot tests and fuzzing

### Takeaway
I found little authoritative operator-specific guidance in this pass. The one primary reference is CAPI: it generates API conversion code and covers it with fuzz round-trip tests (`FuzzTestFunc`) rather than hand-written tests.

### Cited Findings
- CAPI tests generated conversion functions with the `FuzzTestFunc` util: "Don't add tests for conversion code; the fuzz conversion tests already cover it." — [CAPI testing](https://cluster-api.sigs.k8s.io/developer/core/testing)

### Inferences
- Reasonable practices, not sourced in this pass:
  - Golden files under `testdata/` for the output of the desired-state builders, plus Helm chart rendering. Use an `-update` flag and review diffs in PRs.
  - Go native fuzzing (`go test -fuzz`) on config parsers and renderers, for example rendering `valkey.conf` from CR fields, and on any multi-version CRD conversion.

### Gaps
- I did not fetch sources for snapshot libraries (goldie, cupaloy) or for Go native fuzzing docs. Verify before citing.

## Observability (metrics, secure serving, ServiceMonitor, tracing, logging, Events, probes, pprof)

### Takeaway
Use controller-runtime's built-in Prometheus metrics. Secure the endpoint with `filters.WithAuthenticationAndAuthorization` on port 8443, not kube-rbac-proxy. Ship a ServiceMonitor with TLS, ideally with cert-manager certs. Register custom operand metrics on `metrics.Registry`. Expose healthz and readyz probes, and keep pprof off or protected. There is no built-in OTel tracing in controller-runtime; tracing is DIY through `rest.Config` transport wrapping.

### Cited Findings
- Built-in metrics — [kubebuilder metrics reference](https://book.kubebuilder.io/reference/metrics-reference):
  - workqueue metrics: `workqueue_depth`, `_adds_total`, `_queue_duration_seconds`, `_work_duration_seconds`, `_unfinished_work_seconds`, `_longest_running_processor_seconds`, `_retries_total`
  - `rest_client_requests_total`
  - controller metrics: `controller_runtime_reconcile_total`, `_reconcile_errors_total`, `_terminal_reconcile_errors_total`, `_reconcile_time_seconds`, `_max_concurrent_reconciles`, `_active_workers`
  - webhook metrics: `controller_runtime_webhook_latency_seconds`, `_requests_total`, `_requests_in_flight`
- Newer metrics — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases):
  - v0.23.0 added `controller_runtime_reconcile_timeouts_total`
  - v0.25.0 added opt-in client-go REST client metrics and configurable histogram buckets
  - v0.25.2 added metrics handler options and a read-your-writes wait-duration metric
- Custom metrics: declare collectors at package level and call `metrics.Registry.MustRegister(...)` in `init()` — [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics)
- Secure serving with `filters.WithAuthenticationAndAuthorization`:
  - authenticates via TokenReview and authorizes via SubjectAccessReview
  - the manager needs `create` on `tokenreviews` and `subjectaccessreviews`
  - scrapers need a ClusterRole with `nonResourceURLs: ["/metrics"]` and verb `get`
  - adds a dependency on `k8s.io/apiserver`
  - [pkg.go.dev metrics/filters](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/metrics/filters)
- Kubebuilder defaults for metrics — [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics):
  - the authn/authz filter is the default since Kubebuilder v4.1.0, set as `metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization`
  - the port is 8443
  - a metrics-reader ClusterRole is scaffolded, but the binding is not
- Kubebuilder TLS guidance — [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics):
  - the default self-signed cert is "not recommended for production"
  - from v4.4.0 you can opt in to cert-manager certs, together with a ServiceMonitor TLS patch
  - the optional NetworkPolicy "does not provide authentication or authorization"
- Known limitations of the filter — [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics):
  - cache TTL and timeouts are hardcoded
  - there is no `alwaysAllow` for paths or groups
  - it depends on reaching the apiserver, so metrics can be lost during network instability
- DEPRECATED: kube-rbac-proxy, announced 15 May 2024 — [kubebuilder discussion #3907](https://github.com/kubernetes-sigs/kubebuilder/discussions/3907), [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics):
  - Kubebuilder discontinued it, and the `gcr.io/kubebuilder/kube-rbac-proxy` images became unavailable in early 2025. #3907 gives the date as March 18, 2025.
  - Migration steps: remove the sidecar, serve on 8443, set the `FilterProvider`, disable HTTP/2 by default, and add e2e tests for the metrics endpoint.
- ServiceMonitor:
  - uncomment `../prometheus` in `config/default/kustomization.yaml`
  - Prometheus Operator RBAC may by default cover only the `default` and `kube-system` namespaces
  - [kubebuilder metrics](https://book.kubebuilder.io/reference/metrics)
- Probes and pprof — [pkg.go.dev manager.Options](https://pkg.go.dev/sigs.k8s.io/controller-runtime/pkg/manager#Options):
  - `HealthProbeBindAddress` ("0" disables it), with `ReadinessEndpointName` (default `readyz`) and `LivenessEndpointName` (default `healthz`), and `AddHealthzCheck` / `AddReadyzCheck`
  - `PprofBindAddress` is off when "" or "0". It can expose sensitive data, so it must be protected.
  - `GracefulShutdownTimeout`, where 0 disables graceful shutdown and a negative value means no timeout
- Events — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases):
  - v0.23.0 moved events to the new `events.k8s.io` API, and RBAC must grant that group instead of core
  - v0.25.0 added a new EventRecorder interface (breaking)
- Tracing — [controller-runtime releases](https://github.com/kubernetes-sigs/controller-runtime/releases), [golinuxcloud (third-party)](https://www.golinuxcloud.com/kubernetes-operator-opentelemetry-tracing/), [k8s component-base tracing](https://beta.pkg.go.dev/k8s.io/component-base/tracing@v0.25.3):
  - Recent controller-runtime release notes list only OTel dependency bumps (v1.41 in v0.24, v1.44 in v0.25) and no tracing feature.
  - A third-party recipe wraps `cfg.WrapTransport` with `otelhttp.NewTransport` so client-go calls become child spans of a span started in Reconcile.
  - The k8s `component-base/tracing` package has `WrapperFor` to add tracing to a `*rest.Config`.
- Logging — [go-logr/logr](https://redirect.github.com/go-logr/logr), [logr slogr.go](https://sources.debian.org/src/golang-github-go-logr-logr/1.4.2-2/slogr/slogr.go), [Go wiki slog](https://go.dev/wiki/Resources-for-slog):
  - logr provides `FromSlogHandler` and `ToSlogHandler`, and `slogr.NewLogr` is deprecated
  - zapr v1.3.0 implements the slog sink, so one zap logger can serve both logr and slog
  - controller-runtime v0.25.0 passes the manager logger to the leader elector through context — [releases](https://github.com/kubernetes-sigs/controller-runtime/releases)

### Inferences
- Audit checklist items:
  - Neither the kube-rbac-proxy sidecar nor `gcr.io/kubebuilder` images are present.
  - `FilterProvider` is set, with the `tokenreviews` and `subjectaccessreviews` RBAC, and a metrics-reader binding exists for Prometheus.
  - The metrics cert comes from cert-manager, not the self-signed default.
  - HTTP/2 is disabled on the metrics and webhook servers unless needed. This came from #3907 and relates to the 2023 HTTP/2 rapid-reset CVEs; the CVE link is not sourced here.
  - ServiceMonitor ships in the chart and is optional.
  - Custom operand metrics exist, for example cluster ready shards, failover count, last successful reconcile timestamp, and replication lag. They use low-cardinality labels: namespace and name, not pod IPs.
  - PrometheusRule alerts on `controller_runtime_reconcile_errors_total` rate, workqueue depth and reconcile latency.
  - Events RBAC uses `events.k8s.io` on controller-runtime v0.23 or later.
  - Readyz includes the webhook server check if webhooks are served.
  - pprof is disabled by default and only enabled in a debug overlay.
  - Structured JSON logs in production (zap `--zap-devel=false`), with the reconcile request keys included.
- OTel tracing is optional and DIY. Treat it as nice-to-have rather than an audit fail.

### Gaps
- I did not verify a controller-runtime webhook readiness checker (`GetWebhookServer().StartedChecker()`); the manager page did not show it.
- I did not verify OTel Go SDK stability status pages.
- I found no primary source on an official controller-runtime OTel integration; none appears to exist.

## CI practices (golangci-lint, govulncheck, multi-k8s matrix)

### Takeaway
The Kubebuilder scaffold ships `lint`, `lint-fix` and `lint-config` (config verification) Makefile targets for golangci-lint. kube-api-linter is a golangci-lint plugin being proposed for the scaffold. Mature operators run e2e across a matrix of about 5 to 7 k8s minors.

### Cited Findings
- The Kubebuilder scaffold Makefile has `lint`, `lint-fix` and `lint-config` targets; `lint-config` verifies the golangci-lint config. The tutorial pins Go 1.25.3, ginkgo v2.27.2 and k8s.io/api v0.35.0 — [kubebuilder basic project](https://master.book.kubebuilder.io/cronjob-tutorial/basic-project)
- kube-api-linter:
  - ships as a golangci-lint module or plugin
  - Kubebuilder issue #4809 proposes adding it to the scaffold, and PR #4888 was WIP at the time of the source
  - [kubebuilder #4809](https://github.forks.workers.dev/kubernetes-sigs/kubebuilder/issues/4809), [kube-api-linter mirror](https://gitee.com/mirrors_kubernetes-sigs/kube-api-linter)
- The golangci-lint v2 config format starts with `version: "2"` — [luci-go .golangci.yaml](https://chromium.googlesource.com/infra/luci/luci-go/+/edaa1ba51c8e/config/.golangci.yaml)
- Kubernetes itself uses a `logcheck` custom golangci plugin for structured-logging rules — [k8s hack/golangci.yaml mirror](https://cos.googlesource.com/third_party/kubernetes/+/refs/heads/release-R129/hack/golangci.yaml)
- Matrix examples:
  - CNPG tests k8s 1.31 through 1.37 on every commit — [CNPG e2e](https://cloudnative-pg.io/docs/1.30/e2e/)
  - setup-envtest picks the newest k8s by default since controller-runtime v0.23.0, so pin it explicitly — [releases](https://github.com/kubernetes-sigs/controller-runtime/releases)

### Inferences
- Audit checklist items:
  - golangci-lint v2 config including `kube-api-linter` on the `api/` packages
  - `govulncheck ./...` in CI. A gopls vulncheck tool exists in this environment, but it is not a cited source.
  - `go test -race` for unit and envtest
  - an envtest matrix over the oldest and newest supported k8s
  - a kind e2e matrix over at least the oldest and newest supported k8s
  - artifact upload of logs and dumps on failure
  - Dependabot or Renovate for actions and Go modules

### Gaps
- I did not fetch the govulncheck docs or the golangci-lint v2 migration docs directly.
- I could not confirm the exact current `.golangci.yml` Kubebuilder scaffolds, or whether kube-api-linter is now merged into the scaffolds.
