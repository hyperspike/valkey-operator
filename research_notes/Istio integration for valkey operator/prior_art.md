# Prior art: Istio / service-mesh integration in Kubernetes database operators and charts

Research date: 2026-12-12. Sources are a mix of vendor docs, GitHub issues/PRs (read via `gh`), and Istio/Linkerd docs. Third-party tutorials (oneuptime.com etc.) were deliberately not relied on.

## Redis/Valkey operators and charts: what Istio-specific knobs/docs exist?

### Takeaway
No Redis/Valkey operator found ships a first-class "Istio mode". The recurring failure modes that users hit (and that every issue thread converges on) are: (1) replicas announcing `127.0.0.1`/`127.0.0.6` because the master sees the sidecar's inbound source address, fixed by setting `replica-announce-ip` (and `cluster-announce-ip`) to the pod IP/FQDN; (2) cluster-bus port 16379 missing from a Service, so the sidecar has no listener and STRICT mTLS breaks gossip; (3) no way to pass pod annotations/labels (e.g. `sidecar.istio.io/inject`, `excludeInboundPorts`) through the CR. Charts mostly fix this via correct port naming and annotation passthrough. Redis Enterprise documents only Istio *ingress* (Gateway + VirtualService, user-created).

### Cited Findings
**OT-CONTAINER-KIT redis-operator (OpsTree)**
- Discussion #277 (May 2022): RedisCluster breaks under STRICT mTLS. Sidecar logs `"- - -" 0 NR filter_chain_not_found` (turned out to be a non-mesh Prometheus scraper). The real cause was that the cluster gossip port 16379 wasn't exposed on any Service, so members couldn't talk under mTLS. The operator-managed headless Service doesn't include it and manual edits get reverted. The workaround was an extra user-created headless Service exposing only 16379. No maintainer reply. — [OT discussion #277](https://github.com/OT-CONTAINER-KIT/redis-operator/discussions/277)
- Issue #1039 (Aug 2024, "Redis Cluster doesn't functional under Istio Service Mesh"): with sidecars, after "cluster creation commands" the nodes don't know about each other ("Not all leader are part of the cluster"). A commenter noted there was no way to pass `sidecar.istio.io/inject: 'false'` to Redis pods via the CR, and no TPROXY interception option in their environment. Closed June 2025. — [OT issue #1039](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1039)
- Issue #2000 (opened 2026-12-02, open): behind an Istio sidecar, the master's `INFO replication` reports `slave0:ip=127.0.0.6` (Istio's inbound passthrough source address). The preStop `CLUSTER FAILOVER` hook then targets the master itself, fails silently (exit 0), and failover falls back to `cluster-node-timeout`. `CLUSTER NODES` is fine because `cluster-announce-ip` is set. Verified workaround is to set `replica-announce-ip` to `status.podIP` via an init container, after which manual failover takes about 10 ms. The alternative `traffic.sidecar.istio.io/excludeInboundPorts: "6379"` "takes Redis traffic out of the mesh". The maintainer (drivebyer) prefers setting `replica-announce-ip` alongside `cluster-announce-ip` in the bootstrap config over more shell parsing in preStop. — [OT issue #2000](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/2000)
- Related PRs: #1685 "use pod FQDN for replica-announce-ip and sentinel announce-ip" (closed 2026-12-06), #2007 (closed), #2011 "fix(cluster): announce replica IP during bootstrap" (open). — [gh search PRs, OT-CONTAINER-KIT/redis-operator "istio"](https://github.com/OT-CONTAINER-KIT/redis-operator/pulls?q=istio)
- Issue #1943 (Oct 2026) is a user evaluation of v0.27.0 on Istio **ambient** 1.30 + Cilium 1.18 + Kyverno. Ambient was used as a test environment. I did not extract any ambient-specific failure from it. — [OT issue #1943](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1943)
- Older issues #501 "Can not form a cluster when injecting Istio-Proxy" (2023) and #575 "How to enable istio using this redis operator?" (2024) were closed as stale. — [OT issues search](https://github.com/OT-CONTAINER-KIT/redis-operator/issues?q=istio)

**spotahome redis-operator**
- Issue #312 (2021): with sidecar injection, `INFO replication` shows `slave0:ip=127.0.0.1`, which leads to `NOGOODSLAVE No suitable replica to promote`. The fix is `replica-announce-ip`, via `.spec.redis.command: ["/bin/sh","-c","redis-server /redis/redis.conf --replica-announce-ip \"$(hostname -i)\""]`. — [spotahome #312](https://github.com/spotahome/redis-operator/issues/312)
- Issue #396 "Feature Request: Istio Support" (2022, closed stale) lists three requirements. (1) Operator should set `replica-announce-ip` to the pod IP by default ("should not create problems in any environment"). (2) Add a headless Service with port named `tcp-redis` and `publishNotReadyAddresses: true` so sidecars know the port, even though the operator itself still connects by pod IP. (3) Do the same for sentinel (`tcp-sentinel`, 26379). The requester notes Istio was attractive because the operator lacked native TLS. — [spotahome #396](https://github.com/spotahome/redis-operator/issues/396)
- Issue #93 (2019): liveness probe failures traced to the injected Istio proxy. — [spotahome #93](https://github.com/spotahome/redis-operator/issues/93)

**Bitnami charts (redis, redis-cluster)**
- bitnami/redis changelog has "Service port rename for istio protocol selection (#5679)". — [bitnami/charts redis CHANGELOG](https://github.com/bitnami/charts/blob/main/bitnami/redis/CHANGELOG.md)
- bitnami/redis and redis-cluster added `allowExternalEgress` "to avoid breaking istio" in the NetworkPolicy (#22955, #22977). — [redis CHANGELOG](https://github.com/bitnami/charts/blob/main/bitnami/redis/CHANGELOG.md); [redis-cluster CHANGELOG](https://github.com/bitnami/charts/blob/main/bitnami/redis-cluster/CHANGELOG.md)
- bitnami/redis-cluster: "the istio annotation goes in podAnnotations (#6170)", i.e. users are expected to use generic `podAnnotations` passthrough. — [redis-cluster CHANGELOG](https://github.com/bitnami/charts/blob/main/bitnami/redis-cluster/CHANGELOG.md)
- bitnami/redis-cluster has a configurable `metrics.service.ports.appProtocol` (#28380), only for the metrics port. — [redis-cluster values.yaml](https://github.com/bitnami/charts/blob/main/bitnami/redis-cluster/values.yaml)
- Bitnami's general position: charts "are not designed for Istio" but can be integrated through custom sidecars, labels, and annotations. — [VMware Tanzu App Catalog redis docs (search snippet)](https://docs.vmware.com/en/VMware-Tanzu-Application-Catalog/services/apps/GUID-apps-redis-index.html)
- Redis Cluster under a sidecar: CLUSTER MEET fails. The forum workaround is `traffic.sidecar.istio.io/excludeInboundPorts: "16379"`, which the poster acknowledges means the cluster bus isn't mTLS'd ("not suitable for production"). — [discuss.istio.io thread](https://discuss.istio.io/t/is-it-possible-to-create-a-redis-cluster-within-kubernetes-using-a-istio-search-mesh/4190)

**Redis Enterprise operator**
- Docs page "Configure Istio for external routing": Istio Ingress gateway as an alternative to NGINX/HAProxy ingress. Users create a `Gateway` and `VirtualService` themselves, TLS passthrough is required, and clients must support TLS+SNI. The latest 8.x docs warn against partial wildcard hostnames. — [redis.io: Configure Istio for external routing](https://redis.io/docs/latest/operate/kubernetes/networking/istio-ingress/); [support KB on partial wildcards](https://support.redislabs.com/hc/en-us/articles/30446436267666-Istio-Ingress-Fails-for-Redis-on-Kubernetes-with-Partial-Wildcard-Hostnames)
- Istio 1.12.0 was listed as tested in the 6.2.8-11 release notes (Jan 2022). — [REK 6.2.8-11 release notes](https://redis.io/docs/latest/operate/kubernetes/release-notes/previous-releases/k8s-6-2-8-11-2022-01/)

**Valkey operators (SAP, valkey-io, chideat, others)**
- GitHub issue search for "istio" in SAP/valkey-operator and valkey-io/valkey-operator returned nothing. Web search found no Istio docs for SAP valkey-operator. — [SAP/valkey-operator](https://github.com/sap/valkey-operator)

**Istio's own Redis guidance**
- Older Istio FAQ (v1.5–1.9): Redis replicas should use `replica-announce-ip` to announce the correct address. — [Istio v1.9 Applications FAQ](https://istio.io/v1.9/faq/applications)
- Istio lists `redis` among experimental protocols that need Pilot env vars to enable the Envoy Redis filter. — [Istio Protocol Selection](https://istio.io/docs/ops/configuration/traffic-management/protocol-selection/)
- Houzz ran Redis Cluster behind sidecars using EnvoyFilter for cluster-aware routing. When moving to ambient, Redis cluster support via EnvoyFilter wasn't available. — [Tetrate blog](https://tetrate.io/blog/scaling-redis-in-ambient-mesh-with-envoy-gateway)

### Inferences
- The single highest-value thing a Redis/Valkey operator can do is set `replica-announce-ip` (and `cluster-announce-ip`/`cluster-announce-hostname`) to the pod IP or FQDN unconditionally. Two independent projects' users (spotahome 2021/2022, OT 2026) hit the same bug, and both argue it is harmless outside the mesh.
- Second: every port the pods listen on, including the cluster bus (16379) and sentinel, should be on a (headless) Service with protocol-prefixed names or `appProtocol`, with `publishNotReadyAddresses: true`, so sidecars build inbound listeners. This matters most under STRICT mTLS.
- Third: generic pod annotation/label passthrough. Its absence is a top complaint (OT #1039, k8ssandra #1344).
- The "exclude port from sidecar" workaround is commonly suggested but takes traffic out of mTLS. It should be documented as an escape hatch, not a default.

### Gaps
- Did not verify whether the current Bitnami valkey/valkey-cluster charts name ports `tcp-redis`/`tcp-valkey` or set `appProtocol`. Only the changelog entries above were found.
- Could not confirm whether any Redis/Valkey project documents Istio ambient specifically (beyond OT #1943 being run on ambient).
- SAP valkey-operator docs were not fetched in full. The absence of Istio material there is based on search, not a read of the README.

## Other operators with mature mesh docs: what do they do?

### Takeaway
The mature pattern is documentation plus annotations, not generated Istio policy CRs. ECK (the most detailed doc) generates no Istio objects, puts the operator in the mesh, excludes the webhook port, and lets users disable the operator's self-signed TLS. Couchbase is the only DB operator found with a CR-level switch (`spec.networking.networkPlatform: Istio`). The only operators that generate Istio CRs are doing it for **ingress** (Koperator creates Gateway/VirtualService), not for mTLS policy. Percona MongoDB (Feb 2026) added automatic `appProtocol` on all Services. Native-sidecar compatibility mostly shows up as bugs in operators' own mutating webhooks or as Job-hang problems.

### Cited Findings
**Elastic ECK** (tested with Istio 1.24.3)
- Operator must be in the mesh: label the `elastic-system` namespace `istio-injection=enabled`. Exclude webhook port 9443 with `traffic.sidecar.istio.io/excludeInboundPorts: "9443"` and `includeInboundPorts: '*'`. The webhook `failurePolicy` is `Ignore`, so it degrades gracefully. — [ECK: Istio](https://www.elastic.co/docs/deploy-manage/deploy/cloud-on-k8s/k8s-service-mesh-istio)
- On Elasticsearch, exclude transport port 9300 inbound and outbound (`excludeOutboundPorts: "9300"`, `excludeInboundPorts: "9300"`), so ES transport, which has its own TLS, bypasses the mesh. Add 443 to outbound exclusions for init containers under Istio CNI (plugin downloads). — same
- Disable the operator's self-signed HTTP TLS with `spec.http.tls.selfSignedCertificate.disabled: true`. Caveat: "Strict mTLS mode is currently not compatible with Elastic Stack features requiring TLS". For those, keep native TLS and use PERMISSIVE via DestinationRule/PeerAuthentication. — same
- If operator logs show 503s, users create a `DestinationRule` with `tls.mode: ISTIO_MUTUAL`. APM needs `sidecar.istio.io/rewriteAppHTTPProbers: "true"`. ECK generates **no** Istio resources. — same

**Couchbase Autonomous Operator** (docs 2.5–2.8)
- Istio support is off by default and enabled via `couchbaseclusters.spec.networking.networkPlatform: Istio`. — [Couchbase: Istio overview](https://docs.couchbase.com/cloud-native-database/istio-overview.html)
- "Istio is currently the only supported service mesh." The dynamic admission controller cannot use STRICT mTLS because the API server has no Envoy; it must use no or PERMISSIVE mTLS. "You should not configure the Kubernetes Operator to use TLS if the service mesh is already providing an mTLS transport." "IP-based networking should not be used with strict mTLS." Enable the mesh in the namespace before installing the operator. You cannot toggle the mesh in a namespace where the operator is already running. External clients and XDCR must use no or PERMISSIVE mTLS. Migrating to STRICT during upgrade breaks node-to-node communication, and a PERMISSIVE upgrade is "untested, therefore unsupported". — [Couchbase Operator 2.8 networking concepts](https://docs.couchbase.com/operator/2.8/concept-kubernetes-networking.md); [2.6](https://docs.couchbase.com/operator/2.6/concept-kubernetes-networking.md)

**Koperator (Adobe, formerly Banzai Cloud Kafka operator)**
- Optional `ingressController: "istioingress"` with `istioIngressConfig.gatewayConfig.mode: ISTIO_MUTUAL`. Koperator creates Deployment/Service plus Istio `Gateway` and `VirtualService`. It previously required a `istioControlPlane` reference to the (now deprecated) banzaicloud istio-operator, and that dependency was removed in favour of standard Istio resources. — [Koperator Istio integration](https://opensource.adobe.com/koperator/docs/istio-integration) (page returned 404 on direct fetch 2026-12-12; content from search snippet); [pkg.go.dev istioingress](https://pkg.go.dev/github.com/banzaicloud/koperator/pkg/resources/istioingress)

**Percona Operator for MongoDB 1.22.0** (2026-02-25)
- K8SPSMDB-1062: the operator automatically sets `appProtocol: mongo` on all Services, with no CR option, "so meshes like Istio can recognize MongoDB traffic" and to support "reliable cluster formation and mTLS connections". — [PSMDB 1.22.0 release notes](https://docs.percona.com/percona-operator-for-mongodb/RN/Kubernetes-Operator-for-PSMONGODB-RN1.22.0.html); [Percona blog](https://www.percona.com/blog/percona-operator-for-mongodb-1-22-0-automatic-storage-resizing-vault-integration-service-mesh-support-and-more/)
- Percona MySQL: an unresolved forum thread reports operator and HAProxy can't reach PXC pods with injection on. — [Percona forum](https://forums.percona.com/t/percona-mysql8-with-istio-sidecar-injection/14709)

**MongoDB Enterprise Kubernetes Operator**
- Documents Istio only as a reference architecture for multi-cluster, and explicitly states "Istio is not supported by MongoDB". — [MongoDB: Istio service mesh](https://www.mongodb.com/docs/kubernetes-operator/v1.33/reference-architectures/multi-cluster/istio-service-mesh/)

**Crunchy PGO** (blog 2024-12-19, K8s 1.31)
- No PGO-specific Istio config. The guidance is to enable native sidecars (`pilot.env.ENABLE_NATIVE_SIDECARS=true` for Istio; `config.alpha.linkerd.io/proxy-enable-native-sidecar=true` for Linkerd) so pgBackRest backup Jobs complete instead of hanging. — [Crunchy blog: Sidecar service meshes with PGO](https://www.crunchydata.com/blog/sidecar_service_meshes_with_crunchy_postgres_for_kubernetes)

**CloudNativePG**
- Discussion #1280: under Maistra with STRICT mTLS, the operator contacts instance pods by pod IP (status port), which Envoy rejects. The workaround was a headless Service for the status port, but DNS problems remained. — [CNPG discussion #1280](https://github.com/cloudnative-pg/cloudnative-pg/discussions/1280)
- Issue #8980 (Oct 2025): "documentation only mentions istio in passing". The user found that bootstrap Jobs (initdb/join) should not get sidecars, but the Cluster CRD doesn't allow annotating them. The maintainer invited a docs contribution and the issue was closed stale. — [CNPG #8980](https://github.com/cloudnative-pg/cloudnative-pg/issues/8980)

**Zalando postgres-operator**
- Open issues include `pod_role_label` missing with sidecar (#680), wrong `client_addr` in `pg_stat_replication` with Istio (#1629, the same loopback-source-IP class of bug as Redis), Patroni failing to start with injection (#1642), and no pod annotations for logical backup Jobs (#1053). — [zalando #680](https://github.com/zalando/postgres-operator/issues/680); [#1629](https://github.com/zalando/postgres-operator/issues/1629); [#1642](https://github.com/zalando/postgres-operator/issues/1642); [#1053](https://github.com/zalando/postgres-operator/issues/1053)

**k8ssandra**
- #1271 (2024): with Istio native sidecars, pods were rejected because the k8ssandra mutating webhook round-tripped the Pod through old k8s.io (v0.26) types and dropped `restartPolicy: Always` from the injected init container. Fixed by bumping client-go (works in v1.17.0). — [k8ssandra #1271](https://github.com/k8ssandra/k8ssandra-operator/issues/1271)
- #1344 (open): K8ssandraCluster doesn't support pod annotations needed for mesh injection (Linkerd, Istio). #1276 (open): "Integration with Istio Sidecar" question. — [k8ssandra #1344](https://github.com/k8ssandra/k8ssandra-operator/issues/1344); [#1276](https://github.com/k8ssandra/k8ssandra-operator/issues/1276)

**Strimzi**
- No official Strimzi Istio doc found. Community demos inject the sidecar into the cluster operator too (OpenShift Service Mesh). Open issue #2976 asks for arbitrary sidecars/init containers. Historically Strimzi kept its own TLS (issue #2266 "Allow inter-broker TLS to be disabled", closed 2026). — [ConSol labs](https://labs.consol.de/development/2021/02/02/istio_and_kafka_on_openshift.html); [kafka-ossm-demo](https://github.com/michaelalang/kafka-ossm-demo); [strimzi #2266](https://github.com/strimzi/strimzi-kafka-operator/issues/2266)

**CockroachDB / RabbitMQ / Vitess**
- No official Istio docs found. An older CockroachDB operator README states it "has not been tested with Istio". — [cockroach-operator (ecosyste.ms summary)](https://awesome.ecosyste.ms/projects/github.com%2Fcockroachdb%2Fcockroach-operator)

### Inferences
- An explicit feature flag exists in only one DB operator (Couchbase `networkPlatform`). Its documented effect centers on not double-encrypting and avoiding IP-based addressing, which suggests a Valkey `spec.istio`/mesh flag, if added, should mainly switch addressing to DNS/hostname mode and relax native TLS, not create Istio policies.
- Auto-setting `appProtocol` on every Service (Percona 2026) is a recent, low-risk, mesh-agnostic precedent.
- Operators with mutating webhooks must keep k8s.io libraries current, or they will corrupt native-sidecar pods (k8ssandra).
- Jobs (backup/bootstrap) are a recurring pain point (CNPG, Zalando, Crunchy). Separate annotation passthrough for Job pod templates is valuable, and native sidecars are the modern fix.

### Gaps
- Strimzi, CockroachDB, RabbitMQ, Vitess: no official mesh docs found. Did not search Vitess specifically in depth.
- Couchbase docs don't say exactly what `networkPlatform: Istio` changes internally (e.g. port names, DNS addressing). Not confirmed.
- No DB operator found that explicitly documents Istio ambient support.

## Operator-to-workload connectivity when the operator is outside the mesh and workloads use STRICT mTLS

### Takeaway
STRICT mTLS requires both ends to have a mesh identity. An out-of-mesh operator (or the API server calling webhooks) therefore cannot reach STRICT workloads. The documented options are: put the operator in the mesh (ECK, Strimzi demos), use PERMISSIVE for specific ports or workloads (Couchbase DAC, ECK), or exclude specific ports from interception (ECK 9300, Redis 16379/6379 workarounds). Connecting by pod IP is a second failure source.

### Cited Findings
- ECK: "The operator itself must be connected to the service mesh to deploy and manage Elastic Stack resources that you wish to connect to the service mesh." — [ECK: Istio](https://www.elastic.co/docs/deploy-manage/deploy/cloud-on-k8s/k8s-service-mesh-istio)
- Couchbase: STRICT requires "both the client and server need to be running with an Envoy proxy, and be part of the same Istio control plane". The admission controller must be no or PERMISSIVE mTLS because the control plane has no Envoy. — [Couchbase 2.6 networking](https://docs.couchbase.com/operator/2.6/concept-kubernetes-networking.md)
- Istio auto-mTLS falls back to plaintext if one side lacks a sidecar, so out-of-mesh clients succeed only against PERMISSIVE servers. — [discuss.istio.io](https://discuss.istio.io/t/istio-mtls-strange-behavior-bug/8086)
- Istio: "direct calls to pods (for example, `curl <POD_IP>`), rather than Services, will not be matched" by routing rules. Such traffic doesn't get mTLS, routing, or telemetry. — [Istio Application Requirements (v1.32)](https://istio.io/latest/docs/ops/deployment/application-requirements/)
- CNPG under STRICT: the operator's pod-IP calls to the instance status port were rejected. — [CNPG #1280](https://github.com/cloudnative-pg/cloudnative-pg/discussions/1280)
- Istio server-first protocols conflict with PERMISSIVE plus auto protocol detection. Declare them as TCP. Redis is client-first, so this is less of an issue. — [Istio Application Requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)

### Inferences
- For valkey-operator, the realistic options to document are: (a) inject the operator (simplest under STRICT, but the webhook port needs excluding); (b) a port-level PeerAuthentication `portLevelMtls: PERMISSIVE` for the ports the operator uses; (c) the operator uses native Valkey TLS, with those ports excluded from the sidecar. Using Service DNS names / headless per-pod DNS instead of raw pod IPs improves mesh compatibility.

### Gaps
- Did not find a DB operator that documents port-level PeerAuthentication for operator access specifically. This is an inference from Istio semantics.

## Is generating Istio CRs from an operator good practice? Downsides?

### Takeaway
Among the database operators surveyed, generating mesh **policy** CRs (PeerAuthentication/AuthorizationPolicy/DestinationRule) is essentially absent. The norm is documentation, annotation/label passthrough, correct port naming/`appProtocol`, and DNS-based announce addresses. Istio CR generation appears only for opt-in ingress (Koperator Gateway/VirtualService). Koperator's history shows the coupling cost.

### Cited Findings
- ECK generates no Istio resources; all Istio objects in its docs are user-created. — [ECK: Istio](https://www.elastic.co/docs/deploy-manage/deploy/cloud-on-k8s/k8s-service-mesh-istio)
- Redis Enterprise expects users to author Gateway/VirtualService. — [redis.io Istio ingress](https://redis.io/docs/latest/operate/kubernetes/networking/istio-ingress/)
- Koperator originally depended on the banzaicloud istio-operator's `IstioControlPlane` CR. When that operator was deprecated, Koperator had to migrate to standard Istio `Gateway`/`VirtualService`. This is a concrete example of CRD dependency and version-skew cost. — [Koperator Istio integration (snippet)](https://opensource.adobe.com/koperator/docs/istio-integration)
- Percona chose the mesh-agnostic route (automatic `appProtocol`) for 2026 mesh support rather than generating Istio CRs. — [PSMDB 1.22.0 RN](https://docs.percona.com/percona-operator-for-mongodb/RN/Kubernetes-Operator-for-PSMONGODB-RN1.22.0.html)
- MongoDB explicitly does not support Istio, and documents it only as one option. — [MongoDB Istio reference architecture](https://www.mongodb.com/docs/kubernetes-operator/v1.33/reference-architectures/multi-cluster/istio-service-mesh/)

### Inferences
- Downsides of generating Istio CRs (inferred, not found argued explicitly in a primary source):
  - It needs an optional-CRD dependency (an `istio.io` scheme, plus watches that must tolerate the CRD being absent).
  - It needs extra RBAC on `security.istio.io` / `networking.istio.io`.
  - Istio API versions churn (v1alpha3 to v1beta1 to v1), which adds version skew.
  - Generated policies can conflict with platform-team-owned mesh policy (namespace- or mesh-wide PeerAuthentication).
  - It is Istio-specific, and gives nothing for Linkerd/Cilium.
- A defensible middle ground: optional, off-by-default generation of a narrowly scoped `PeerAuthentication` (`portLevelMtls`) or `DestinationRule`, only if users ask. Otherwise, ship YAML examples in docs.

### Gaps
- No primary-source blog or maintainer statement was found that explicitly argues for or against operators generating PeerAuthentication/AuthorizationPolicy. The downsides above are reasoning, not citations.

## Linkerd and generic "service mesh friendly" design

### Takeaway
Linkerd's model is similar, with mesh-specific spellings: skip detection with `appProtocol: linkerd.io/opaque` or `config.linkerd.io/opaque-ports`, bypass with `skip-inbound/outbound-ports`, and use native sidecars for Jobs. Redis 6379 is in Linkerd's default opaque-ports list, but a Valkey cluster bus port (16379) or custom ports are not. A mesh-agnostic operator therefore needs generic pod/Job annotation passthrough plus configurable `appProtocol`.

### Cited Findings
- Linkerd protocol detection waits up to 10 s for client bytes. Server-speaks-first protocols time out and fall back to opaque TCP. Set `appProtocol: linkerd.io/opaque` (alias `linkerd.io/tcp`) on Service ports, or use the `config.linkerd.io/opaque-ports` annotation for headless Services, direct pod connections, and unmeshed clients. The annotation **replaces** the default list. 6379 is in the default opaque list. `config.linkerd.io/skip-outbound-ports` bypasses the proxy. (Docs for Linkerd 2.20 edge.) — [Linkerd: Protocol detection](https://linkerd.io/2-edge/features/protocol-detection/)
- Linkerd native sidecar for Jobs: namespace annotation `config.alpha.linkerd.io/proxy-enable-native-sidecar=true`. — [Crunchy blog](https://www.crunchydata.com/blog/sidecar_service_meshes_with_crunchy_postgres_for_kubernetes)
- Istio native sidecars are used to fix Jobs that never complete. — [Istio blog: Kubernetes native sidecars](https://istio.io/latest/blog/2023/native-sidecars/)
- Generic Istio requirements that apply regardless of mesh: no app UID 1337; `istio-init` needs NET_ADMIN/NET_RAW (privileged PSA) unless Istio CNI is used; avoid Envoy ports 15000–15090; set `app.kubernetes.io/name`/version labels for telemetry. — [Istio Application Requirements v1.32](https://istio.io/latest/docs/ops/deployment/application-requirements/)

### Inferences
- A "mesh-friendly" checklist for valkey-operator:
  1. Pod IP/FQDN announce settings (`replica-announce-ip`, `cluster-announce-ip`/`-hostname`) set unconditionally.
  2. All ports (client, cluster bus, sentinel, metrics) on Services, with `tcp-`/`redis-` names and/or a configurable `appProtocol`.
  3. Headless Service with `publishNotReadyAddresses: true`.
  4. Pod and Job annotation/label passthrough, separately for the workload and Jobs.
  5. Option to disable native TLS when the mesh provides mTLS (Couchbase/ECK precedent).
  6. Webhook client-go kept current for native-sidecar compatibility.
  7. Avoid UID 1337 and ports 15000–15090.
  8. Docs for operator-in-mesh vs PERMISSIVE vs port exclusion.

### Gaps
- Did not verify whether ambient mode (ztunnel) changes the loopback source-IP problem. Ambient redirects at the node level without a per-pod sidecar, so the 127.0.0.6 issue likely doesn't occur, but no source confirms this.
- Did not find Linkerd docs specific to Redis Cluster's bus port.
