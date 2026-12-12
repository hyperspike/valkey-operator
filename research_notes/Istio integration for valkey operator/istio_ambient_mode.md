# Istio Ambient Mode for Valkey/Redis and Stateful Workloads (as of Dec 2026)

Context: the current Istio docs are labeled release-1.32 (1.32.1). Istio 1.31.0 shipped Aug 31, 2026. Unless noted, "latest" doc citations refer to 1.32.x.

## 1. Ambient status, ztunnel L4 handling, HBONE/15008, pod-IP traffic, headless services and StatefulSets

### Takeaway
Ambient mode reached GA in Istio 1.24 (Nov 2024), with ztunnel, waypoints and their APIs marked Stable. ztunnel is a per-node L4 proxy that carries any TCP traffic between mesh pods over HBONE (mTLS inside HTTP CONNECT) to port 15008. Traffic addressed to a pod IP goes straight to that pod and keeps its original destination port. That means Valkey cluster-bus traffic (port+10000) and MOVED/ASK redirects to pod IPs should work at L4 without special configuration. I found no Valkey-specific confirmation, though.

### Cited Findings
- Ambient's data plane went GA in Istio v1.24 (announced Nov 2024). The TOC marked ztunnel, waypoints and the related APIs Stable, and the project says sidecar mode remains supported. — [Istio blog: Ambient reaches GA in v1.24](https://istio.io/blog/2024/ambient-reaches-ga/); [CNCF repost](https://www.cncf.io/blog/2024/11/07/fast-secure-and-simple-istios-ambient-mode-reaches-general-availability-in-v1-24/)
- Downstream support labels differ from upstream. Red Hat OpenShift Service Mesh 3.2 lists ztunnel core and waypoint core as GA, VirtualService-on-waypoint as Tech Preview, and Gateway API TLSRoute/TCPRoute on waypoints as Developer Preview. — [Red Hat OSSM 3.2 ambient docs](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.2/html/installing/ossm-istio-ambient-mode)
- Recent version features:
  - Istio 1.29 turned on DNS capture by default for ambient. Only new pods get it; existing pods need a restart or iptables reconciliation, which is now on by default.
  - 1.29 added optional NetworkPolicy deployment for istiod, istio-cni and ztunnel, CRL support in ztunnel, and an experimental dry-run AuthorizationPolicy in ztunnel.
  - 1.29 promoted ambient multi-network multicluster to Beta.
  - Sources: [Istio 1.29 announcement](https://istio.io/news/releases/1.29.x/announcing-1.29); [1.29 upgrade notes](https://istio.io/latest/news/releases/1.29.x/announcing-1.29/upgrade-notes/); [Ambient multi-network beta blog](https://istio.io/blog/2026/ambient-multinetwork-multicluster-beta)
- Istio 1.31.0 (Aug 31, 2026) added weighted waypoint canaries (Alpha; requires ztunnel 1.31+), sizes ztunnel worker threads from DaemonSet CPU requests/limits, and enforces `serviceEntryVisibility` in ambient by default. The notes also state that zone-aware load balancing is not supported in ambient. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes); [Waypoint docs](https://istio.io/latest/docs/ambient/usage/waypoint/)
- Patch fixes in 1.29.x:
  - 1.29.3 fixed ambient on EKS with branch-ENI pods.
  - 1.29.6 fixed a waypoint/ingress drain loop.
  - 1.29.7 fixed a pod/netns mismatch that could make traffic use the wrong identity.
  - Sources: [1.29.3](https://istio.io/latest/news/releases/1.29.x/announcing-1.29.3/); [1.29.6](https://istio.io/latest/news/releases/1.29.x/announcing-1.29.6/); [1.29.7](https://istio.io/news/releases/1.29.x/announcing-1.29.7/)
- How ztunnel handles traffic: traffic from mesh pods is redirected to the node-local ztunnel. ztunnel does mTLS with x509 SPIFFE identities, applies AuthorizationPolicy on inbound, and emits standard TCP metrics. The docs say: "All inbound and outbound L4 TCP traffic between workloads in the ambient mesh is secured by the data plane." — [Ambient data plane (1.32)](https://istio.io/latest/docs/ambient/architecture/data-plane/)
- Pod-IP traffic: "requests to a `Service` will be sent to an endpoint within the `Service`," while "requests directly to a `Pod` IP will go directly to that IP." If the target pod has a workload waypoint, pod-IP traffic goes to that waypoint. — [Ambient data plane](https://istio.io/latest/docs/ambient/architecture/data-plane/)
- In-pod redirection (current design since about 1.21–1.22):
  - The istio-cni node agent enters the pod netns and sets up interception rules.
  - ztunnel opens listeners inside the pod netns: 15008 (HBONE), 15006 (plaintext inbound) and 15001 (outbound).
  - Plaintext inbound is redirected to 15006. HBONE (destination port 15008) goes to the 15008 listener.
  - Probe source 169.254.7.127 is excluded, and mark 0x539 prevents redirect loops.
  - Sources: [Ztunnel traffic redirection (1.32)](https://istio.io/latest/docs/ambient/architecture/traffic-redirection/); [Istio blog: in-pod redirection](https://istio.io/latest/blog/2024/inpod-traffic-redirection-ambient/)
- Headless services and pod-IP waypoints: a waypoint handles only Service-addressed traffic by default (`istio.io/waypoint-for: service`). For pod-IP traffic, "such as calling a headless service by pod IP," it needs `--for workload` or `all`. — [Waypoint docs](https://istio.io/latest/docs/ambient/usage/waypoint/)
- Istio 1.31 fixed a bug that matters for StatefulSets/headless services. ztunnel could route to not-ready endpoints cluster-wide when a Service set `publishNotReadyAddresses: true` together with `PreferSameZone`/`PreferSameNode`. Headless governing services for StatefulSets often set `publishNotReadyAddresses`. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes)
- Istio 1.31 also fixed an IPv6-only bug: a headless Service in a waypoint's scope could produce an empty range matcher that Envoy 1.38 rejected. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes)
- Sidecar-era background: StatefulSet pods often talk to each other and may bind only to the pod IP, which broke sidecars before Istio 1.10. — [Istio blog: StatefulSets made easier with 1.10](https://istio.io/blog/2021/statefulsets-made-easier/)

### Inferences
- Valkey cluster bus (16379), replication (6379) and MOVED/ASK redirects are plain TCP to `podIP:port`. Under ambient, each of these becomes an HBONE tunnel to `podIP:15008`, carrying the original destination port, so no per-port configuration should be needed. This is simpler than sidecar mode, where pod-IP and headless traffic historically needed passthrough/ServiceEntry handling.
- Cluster-aware clients that follow MOVED to pod IPs work at L4. The Houzz failure (Section 5) came from clients that were not cluster-aware and had relied on an Envoy Redis proxy in the sidecar.
- Because L4 security covers TCP only, any UDP is not protected. Valkey does not use UDP, so this should not matter.

### Gaps
- I found no official Istio doc or test that names Redis/Valkey Cluster, the cluster bus or MOVED under ambient. The compatibility claim is inferred from the general pod-IP/TCP behavior.
- I could not confirm from docs whether the app sees the original client source IP on inbound. The traffic-redirection page does not say. This matters for Valkey `CLUSTER NODES` and IP-based ACLs.
- I did not fetch the Istio 1.32.0 release announcement, so 1.32-specific ambient changes are not captured.

## 2. Kubernetes NetworkPolicy interaction (15008, kubelet probe SNAT)

### Takeaway
Yes. Istio's docs (1.23 through 1.32) say any NetworkPolicy restricting ingress to an ambient pod must also allow TCP 15008. Kubelet probes are SNAT'd to 169.254.7.127 (IPv6: `fd16:9254:7127:1337:ffff:ffff:ffff:ffff`), and default-deny policies must allow those addresses with an ipBlock.

### Cited Findings
- Exact guidance:
  - Pod-to-pod ambient traffic is tunneled over 15008 and then proxied to the original destination port.
  - Any NetworkPolicy restricting ingress to an ambient pod must add an exception for 15008.
  - Example: add `- port: 15008, protocol: TCP` alongside the app port (e.g. 8080).
  - Source: [Ambient and Kubernetes NetworkPolicy (1.32)](https://istio.io/latest/docs/ambient/usage/networkpolicy/); same text in [1.23](https://istio.io/v1.23/docs/ambient/usage/networkpolicy) and [1.25](https://istio.io/v1.25/docs/ambient/usage/networkpolicy)
- "Sidecar workloads receiving traffic will also need to allow inbound traffic on port 15008." — [Istio NetworkPolicy doc](https://istio.io/latest/docs/ambient/usage/networkpolicy/)
- Istio does not enforce NetworkPolicy and never bypasses it, so a policy can block Istio traffic. Enforcement happens on the host, outside the pod. — [Istio NetworkPolicy doc](https://istio.io/latest/docs/ambient/usage/networkpolicy/)
- Kubelet probes:
  - Ambient uses iptables SNAT to rewrite node-originated probe packets to 169.254.7.127 (IPv4) or `fd16:9254:7127:1337:ffff:ffff:ffff:ffff` (IPv6).
  - Default-deny namespaces need `ipBlock: cidr: 169.254.7.127/32`, plus `/128` for the IPv6 address on dual-stack or IPv6 clusters.
  - Depending on the CNI, probes may be blocked or ignored.
  - Istio discourages port-based probe allows, because apps often share a port between probes and traffic.
  - Source: [Istio NetworkPolicy doc](https://istio.io/latest/docs/ambient/usage/networkpolicy/)
- Istio 1.31 fixed a bug where, after a node or kubelet restart, ambient pods were not restored to the host health-probe ipset. Kubelet probes were then redirected to ztunnel and rejected. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes)
- Field report (Istio 1.24.2, GKE): after a namespace joined ambient, Redis replicas went into CrashLoopBackOff with "Unable to connect to MASTER". ztunnel logged "deadline has elapsed" on 6379. The Helm-installed NetworkPolicy allowed 15008 and 6379, and removing `Egress` from policyTypes let replication sync start. The issue was redirected without a resolution. — [istio/istio.io#16228](https://github.com/istio/istio.io/issues/16228)
- Big Bang (DoD platform) ambient guidance also adds an ipBlock for 169.254.7.127/32 to allow kubelet health probes. — [Big Bang: prepare application for ambient](https://docs-bigbang.dso.mil/latest/docs/tutorials/ambient-mission-applications/prepare-application/)

### Inferences
- If the operator generates NetworkPolicies, they need these changes for ambient:
  - Ingress must allow TCP 15008 from Valkey peers and clients. Under HBONE, the on-wire destination port is 15008, not 6379/16379.
  - Egress rules from Valkey and client pods must also allow TCP 15008 to peers. This is what #16228 suggests: policies that permit only 6379 egress break replication.
  - Add the probe ipBlock(s) when using default-deny ingress.
  - Port-level NetworkPolicy loses meaning under ambient, because all mesh traffic arrives on 15008. Port restrictions move to Istio L4 AuthorizationPolicy (`ports`).
- Non-mesh clients still connect directly on 6379 in plaintext, so the 6379/16379 allow rules are still needed for them.

### Gaps
- The official doc gives no example of an egress policy allowing 15008. The egress requirement is inferred from the HBONE design and #16228.

## 3. Enrollment, opting out, operator in or out of mesh, STRICT PeerAuthentication, L4 AuthorizationPolicy

### Takeaway
Enroll a workload with `istio.io/dataplane-mode=ambient` on the namespace or pod; the pod label wins. Opt a pod out with `istio.io/dataplane-mode=none`. A sidecar-injected pod is never ambient. STRICT PeerAuthentication rejects plaintext from non-mesh clients, including an out-of-mesh operator. ztunnel enforces L4-only AuthorizationPolicy using principals, namespaces, ipBlocks and ports, so restricting which workloads can reach Valkey is supported without a waypoint.

### Cited Findings
- Labels and selection (1.32):
  - `istio.io/dataplane-mode=ambient` works on a namespace or a pod, and the pod label takes precedence. No restart is needed.
  - `istio.io/dataplane-mode=none` excludes a pod.
  - A pod is ambient only if it has the label (directly or via its namespace), lacks `none`, has no `sidecar.istio.io/status` annotation, and is not in istio-cni `excludeNamespaces`.
  - If both sidecar and ambient are configured, sidecar wins.
  - Istio recommends one mode per namespace.
  - Source: [Add workloads to the mesh](https://istio.io/latest/docs/ambient/usage/add-workloads/)
- Non-mesh pods connect directly to ambient pods. The destination ztunnel enforces L4 policy, and STRICT PeerAuthentication denies that out-of-mesh traffic. Sidecar pods use HBONE to ambient destinations only if `ISTIO_META_ENABLE_HBONE=true`, which is the default in the ambient profile. — [Add workloads](https://istio.io/latest/docs/ambient/usage/add-workloads/)
- ztunnel accepts plaintext by default (PERMISSIVE), and out-of-mesh sources have no peer identity during policy evaluation. — [Ambient data plane](https://istio.io/latest/docs/ambient/architecture/data-plane/)
- PeerAuthentication modes in ambient: PERMISSIVE is the default, STRICT means mTLS only, and DISABLE is not allowed (such policies are ignored). — [L4 policy docs](https://istio.io/latest/docs/ambient/usage/l4-policy/)
- L4 AuthorizationPolicy in ztunnel:
  - Enforced by the receiving ztunnel.
  - Supported fields: `principals`, `namespaces`, `ipBlocks` and their `not*` variants; `ports`/`notPorts`; conditions on `source.ip`, `source.namespace`, `source.principal`, `destination.ip`, `destination.port`.
  - L7 fields (`methods`, `paths`, etc.) are skipped, with these results:
    - An ALLOW rule with L7 fields denies everything.
    - A DENY rule with only L7 fields allows everything.
    - A DENY rule mixing L4 and L7 in one entry denies more broadly than intended.
  - Policies use `selector` and namespace scope; root-namespace policies apply mesh-wide.
  - A waypoint does not preserve source identity. The destination ztunnel sees the waypoint's identity.
  - Source: [Ambient L4 policy](https://istio.io/latest/docs/ambient/usage/l4-policy/)
- The `ambient.istio.io/bypass-inbound-capture: "true"` pod annotation (Alpha) turns off inbound capture for the whole pod. Its documented use is for ingress controllers. I found no documented per-port exclusion in ambient; sidecar annotations such as `traffic.sidecar.istio.io/excludeInboundPorts` do not apply. — [Solo docs: third-party gateways](https://docs.solo.io/istio/1.31.x/traffic-management/ingress/third-party-gateways/); [Istio annotations reference](https://preliminary.istio.io/zh/docs/reference/config/annotations/)
- Istio 1.29 added experimental dry-run AuthorizationPolicy in ztunnel, enabled by an env var. ztunnel below 1.29 does not support it. — [1.29 upgrade notes](https://istio.io/latest/news/releases/1.29.x/announcing-1.29/upgrade-notes/)

### Inferences
- Operator placement:
  - If Valkey namespaces run STRICT, an operator outside the mesh cannot open admin connections (CLUSTER MEET, INFO, failover) to Valkey pods. It is plaintext with no identity, so it is denied.
  - Options:
    - (a) Enroll the operator namespace or pod in ambient. It then gets a SPIFFE identity, and an L4 AuthorizationPolicy can allow it.
    - (b) Keep PERMISSIVE and use `ipBlocks`. This is weak.
    - (c) Run the operator with a sidecar. Sidecars reach ambient pods over HBONE by default in the ambient profile.
  - Recommendation: (a).
- Suggested L4 policy for Valkey pods: ALLOW from:
  - principals in the same Valkey cluster's ServiceAccount, for replication and the cluster bus;
  - the operator's ServiceAccount principal;
  - client namespaces/ServiceAccounts;
  - with `ports` 6379/16379 (plus the metrics port for the Prometheus scraper identity).
- Never include L7 fields in these policies. An ALLOW policy with them silently becomes deny-all.
- The operator should avoid mixing `sidecar.istio.io/inject` and ambient labels on Valkey pods. Sidecar takes precedence and changes behavior.
- To exclude Valkey from the mesh inside an ambient namespace, the operator can set `istio.io/dataplane-mode=none` on the pod template.

### Gaps
- I found no official guidance on operators or controllers that connect to managed pods by pod IP under ambient.

## 4. Waypoints for Redis/Valkey traffic

### Takeaway
Standard Istio waypoints have no Redis L7 support. Redis would be treated as opaque TCP, so a waypoint adds a hop and latency with no L7 benefit. A waypoint is also bypassed or inconsistent for pod-IP traffic unless configured `for: workload`, and it drops the original source identity. Avoid waypoints for Valkey. The one documented exception is a custom Envoy Gateway waypoint running Envoy's Redis proxy filter, which serves clients that are not cluster-aware.

### Cited Findings
- Waypoints are needed only for L7 features: HTTP routing, retries, L7 authz and HTTP telemetry. ztunnel is "scoped to only process traffic at Layer 4." — [Waypoint docs](https://istio.io/latest/docs/ambient/usage/waypoint/)
- Waypoint scope:
  - Waypoints default to `waypoint-for: service`.
  - Pod-IP traffic, for example to a headless service by pod IP, needs `workload` or `all`.
  - If traffic targets a Service without a waypoint, a workload waypoint on the destination pod is not used.
  - The `use-waypoint` label does not guarantee use. If the waypoint is missing or the traffic type doesn't match, ztunnel routes directly and L7 policy is silently skipped. To make the waypoint mandatory, add an L4 AuthorizationPolicy that allows only the waypoint's identity.
  - Source: [Waypoint docs](https://istio.io/latest/docs/ambient/usage/waypoint/)
- Out-of-mesh workloads bypass waypoints. Per the data-plane page, "traffic from sidecars and gateways won't go through any waypoint proxy either." Ingress opt-in exists via `istio.io/ingress-use-waypoint`. — [Ambient data plane](https://istio.io/latest/docs/ambient/architecture/data-plane/); [Add workloads](https://istio.io/latest/docs/ambient/usage/add-workloads/)
- Houzz/Tetrate case (Nov 11, 2025):
  - In sidecar mode, Houzz used an EnvoyFilter to run Envoy's Redis proxy in the sidecar.
  - After moving to ambient, "Redis cluster support via EnvoyFilter was not available." Clients got MOVED responses and failed because they lacked topology awareness.
  - Fix: Envoy Gateway (v1.5.4, with `EnvoyPatchPolicy` enabled; Envoy v1.34.4) as a programmable waypoint running the Redis proxy filter. It handles slot routing, and clients connect to a single endpoint.
  - Source: [Tetrate blog: Scaling Redis in Ambient Mesh with Envoy Gateway](https://tetrate.io/blog/scaling-redis-in-ambient-mesh-with-envoy-gateway)
- Red Hat OSSM 3.2 lists TCPRoute/TLSRoute on waypoints as Developer Preview. — [Red Hat OSSM 3.2](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.2/html/installing/ossm-istio-ambient-mode)
- Istio 1.31 added an `istio-agentgateway-waypoint` GatewayClass. The same notes record an agentgateway bug where TCP to mesh backends could hang for server-first protocols (SMTP, MySQL) and could not reach STRICT mTLS backends; it is now fixed. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes)
- In Istio's 1.24 benchmark, a waypoint costs about 0.25 vCPU and 60 MB at 1k req/s. That is similar to a sidecar and much more than ztunnel's 0.06 vCPU and 12 MB. — [Istio performance and scalability](https://istio.io/docs/ops/deployment/performance-and-scalability/)

### Inferences
- The operator should not create waypoints, and should not label Valkey Services or pods with `istio.io/use-waypoint`. It may set `istio.io/use-waypoint: none` on Valkey resources to override a namespace-wide waypoint.
- Valkey cluster clients must be cluster-aware, as standard Valkey clients are. A Redis-proxy waypoint only makes sense for legacy clients that are not cluster-aware, and it is outside standard Istio.
- If a namespace-wide waypoint exists, Service-addressed traffic (the client's first hop) would go through it, while pod-IP traffic (MOVED targets, cluster bus) would not. The result is inconsistent policy and latency. Another reason to opt Valkey out.

### Gaps
- I found no upstream Istio statement explicitly saying "waypoints do not support the Redis protocol." The inference comes from the absence of Redis in waypoint features and from the Houzz post.

## 5. Known issues with databases in ambient; server-first protocols; long-lived connections and ztunnel restarts

### Takeaway
ambient's HBONE tunnel does no protocol sniffing, so server-first protocols (MySQL, Redis replication handshakes and so on) work better than in sidecar PERMISSIVE mode. The main operational risk is ztunnel restarts. ztunnel cannot hand off established TCP connections, so on upgrade or restart every connection through that node's ztunnel drains and is dropped after `terminationGracePeriodSeconds` (default 30s). Database-specific field reports (Redis in 1.24.2, MongoDB) exist but are unresolved or caused by configuration.

### Cited Findings
- Istio's 2023 design talk says sidecar protocol sniffing breaks server-speaks-first protocols such as MySQL under PERMISSIVE mTLS. Ambient's single HTTP CONNECT-based mTLS tunnel fixes this. — [Conf42 2023 slides (Abdel Sghiouar, Google)](https://conf42.github.io/static/slides/Conf42%20Kube%20Native%202023%20-%20Abdel%20Sghiouar.pdf)
- Solo.io lists "better support for protocols including server-send first protocols" and "apps [that] use their own TLS certificates" as reasons for the HBONE transport. — [Solo.io: Understanding Istio ambient ztunnel and secure overlay](https://solo.io/blog/understanding-istio-ambient-ztunnel-and-secure-overlay)
- ztunnel restarts (Solo docs for Istio 1.31.x):
  - `terminationGracePeriodSeconds` (default 30s) sets how long ztunnel drains before SIGKILL. "Any TCP connection that outlives the grace period is dropped at the node."
  - The docs recommend raising it (example: 300) for persistent DB connections, at the cost of slower node upgrades.
  - TCP keepalives are on by default at a 180s interval. The tuning example uses 90s plus `userTimeoutEnabled`.
  - Source: [Solo ztunnel tuning (1.31.x)](https://docs.solo.io/istio/1.31.x/operations/ztunnel-tuning/)
- ztunnel cannot transfer established TCP connections to its replacement. The old pod stops accepting new connections, serves existing ones until the drain period ends, then closes them. Recommended practice: cordon and drain nodes, or use blue/green node pools, for ztunnel upgrades. — [Red Hat OSSM 3.3: Updating in ambient mode](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.3/html/updating/ossm-updating-openshift-service-mesh-in-ambient-mode); [Alauda: ztunnel update process](https://docs.alauda.io/servicemesh/2.1/updating/update-ambient-mode/ztunnel-update-process.html); [Solo Gloo Mesh ambient upgrade](https://docs.solo.io/gloo-mesh-core/main/istio/ambient/upgrade)
- An Alibaba ASM article says long-lived TCP connections "will inevitably be interrupted" on ztunnel upgrade and recommends setting a maximum connection age. — [besthub/Alibaba: upgrade ztunnel without disruption](https://www.besthub.dev/articles/how-to-upgrade-ztunnel-in-asm-ambient-mode-without-traffic-disruption-1c72cb8cae62) (secondary source)
- Istio 1.31 made waypoints and ingress gateways exit once active connections reach zero, instead of always waiting out the full grace period. It also fixed several istio-cni deadlocks (pod deletion during ztunnel reconnect; startup after node reboot) and a pod/netns pairing bug. — [Istio 1.31.0 change notes](https://istio.io/latest/news/releases/1.31.x/announcing-1.31/change-notes)
- Red Hat OSSM 3.2 release notes list a known ztunnel concurrency issue that limits throughput scalability. — [Red Hat OSSM 3.2 release notes](https://docs.redhat.com/en/documentation/red_hat_openshift_service_mesh/3.2/html/release_notes/ossm-release-notes)
- Redis replicas went into CrashLoopBackOff after ambient enrollment (Istio 1.24.2/GKE). The cause looked tied to NetworkPolicy egress; there was no upstream resolution. — [istio/istio.io#16228](https://github.com/istio/istio.io/issues/16228)
- MongoDB (Percona): intermittent TLS handshake failures after enabling ambient. The suggested workaround was bypassing ztunnel for the DB. — [Percona forum](https://forums.percona.com/t/intermittent-handshake-failures-after-enabling-istio-ambient-mode/40232)
- Redis Cluster with non-cluster-aware clients broke on moving from sidecar+EnvoyFilter to ambient (Section 4). — [Tetrate/Houzz](https://tetrate.io/blog/scaling-redis-in-ambient-mesh-with-envoy-gateway)

### Inferences
- Effect of a ztunnel restart on Valkey:
  - Every Valkey replication link, cluster-bus link and client connection on that node is reset at the end of the grace period.
  - Valkey reconnects automatically. Replicas may need a partial or full resync.
  - Cluster-bus links reconnect. If the outage outlasts `cluster-node-timeout` (default 15s in Valkey), failure detection or failover could trigger.
  - Mitigations:
    - Roll ztunnel by cordoning/draining nodes, which the operator's PodDisruptionBudgets already govern.
    - Raise the ztunnel grace period.
    - Make sure the operator treats the transient disconnect gracefully, for example by not reacting to a single failed health check.
- Kafka/Cassandra/Postgres: I found no specific ambient bug reports beyond the generic long-lived-connection caveat.

### Gaps
- I found no istio/ztunnel GitHub issue that specifically reports Valkey/Redis connection resets or MOVED failures with cluster-aware clients.
- I found no data on whether a ztunnel crash, as opposed to a graceful restart, drops connections immediately. That is likely, but unverified.
- I found no reports for Kafka, Cassandra or Postgres in ambient.

## 6. Performance overhead: ambient vs sidecar for latency-sensitive TCP

### Takeaway
Every source that compares them shows ztunnel-only ambient adding much less latency and CPU/memory than sidecars, because L4 proxying skips HTTP parsing. Published numbers are HTTP-based, though, and I found no Redis or pure-TCP microbenchmark. Adding a waypoint brings overhead back to roughly sidecar levels.

### Cited Findings
- Istio's official benchmark (1.24, 1 KB HTTP/1.1 at 1k rps, Flannel, bare-metal CNCF lab):
  - Sidecar: about 0.20 vCPU and 60 MB.
  - ztunnel: about 0.06 vCPU and 12 MB.
  - Waypoint: about 0.25 vCPU and 60 MB.
  - Latency appears only in charts (no mesh, ambient L4, ambient L4+L7, sidecar). There is no TCP-only data.
  - Source: [Istio performance and scalability](https://istio.io/docs/ops/deployment/performance-and-scalability/)
- arXiv technical report (Nov 2024; Istio version not stated; OpenShift on GCP; Fortio; 3,200 rps):
  - p99 overhead: sidecar about +0.38s (about 166%) vs ambient ztunnel about +0.02–0.03s (about 8%) over a 0.22s baseline.
  - Extra CPU: sidecar about 0.74–0.87 cores vs ambient about 0.23 cores.
  - Disabling HTTP parsing (plain TCP mode) raised sidecar throughput about 5x. The authors attribute sidecar overhead mainly to HTTP parsing, not mTLS.
  - Source: [arXiv 2411.02267](https://arxiv.org/html/2411.02267v1)
- Linkerd's 2025 benchmark (vendor-authored; ambient with waypoint; emojivoto; GKE):
  - At 200 rps, Istio sidecar p99 was 18.5 ms above ambient.
  - At 2,000 rps, Linkerd was 11.2 ms ahead of ambient and 163 ms ahead of sidecar.
  - No ztunnel-only numbers.
  - Source: [Linkerd vs Ambient 2025 benchmarks](https://linkerd.io/2025/04/24/linkerd-vs-ambient-mesh-2025-benchmarks/)
- ztunnel worker threads default to 25% of node logical cores (minimum 2) unless CPU requests are set. Setting `resources.requests.cpu` or `ZTUNNEL_WORKER_THREADS` is recommended. — [Solo ztunnel tuning](https://docs.solo.io/istio/1.31.x/operations/ztunnel-tuning/)

### Inferences
- For Valkey's small-payload, sub-millisecond request/response traffic, ztunnel adds two userspace TCP proxy hops plus mTLS per request path (client node ztunnel and server node ztunnel). The relative overhead may be noticeable even though the absolute overhead is small. Sidecar mode in TCP mode has a similar two-proxy path at higher CPU cost.
- Size ztunnel CPU on nodes hosting Valkey, because it is shared by every pod on the node.

### Gaps
- I found no published Redis/Valkey (redis-benchmark / memtier) results under ambient vs sidecar, and no TCP-only p50/p99 numbers for ztunnel. This should be measured in e2e.

## 7. Interaction with application-native TLS (double encryption)

### Takeaway
ztunnel is L4-only and wraps whatever bytes the app sends in its HBONE mTLS. If Valkey's own TLS is on, traffic between mesh pods is encrypted twice. I found no documented per-port opt-out. The only bypass is the pod-wide Alpha annotation, and PeerAuthentication DISABLE is ignored in ambient.

### Cited Findings
- ztunnel works strictly at L4 and does not inspect application protocols. — [Tigera: Sidecarless mTLS with ztunnel](https://www.tigera.io/?p=65683)
- One design motivation for HBONE was incremental adoption "especially when apps use their own TLS certificates." — [Solo.io blog](https://solo.io/blog/understanding-istio-ambient-ztunnel-and-secure-overlay)
- PeerAuthentication `DISABLE` is not allowed in ambient (such policies are ignored), so you cannot turn off mesh mTLS per workload via PeerAuthentication. — [Ambient L4 policy](https://istio.io/latest/docs/ambient/usage/l4-policy/)
- `ambient.istio.io/bypass-inbound-capture` (Alpha, pod-level) disables inbound capture for the whole pod. — [Solo docs](https://docs.solo.io/istio/1.31.x/traffic-management/ingress/third-party-gateways/)

### Inferences
- Operator options when ambient is detected:
  - (a) Disable Valkey-native TLS and rely on ztunnel mTLS plus L4 AuthorizationPolicy. This gives identity-based authz and avoids cert management for intra-cluster traffic.
  - (b) Keep native TLS for defense in depth or clients outside the mesh, and accept double encryption CPU cost.
  - (c) Opt Valkey pods out with `dataplane-mode=none`.
- Native TLS still matters for clients outside the mesh and cross-cluster clients.
- With native TLS on, the mesh cannot see anything beyond L4 anyway, which is consistent with "no waypoint."

### Gaps
- I found no official Istio guidance or benchmark on double-encryption overhead in ambient.

## Sidecar mode comparison (summary)

### Takeaway
For Valkey, ambient is a better fit than sidecars. It avoids init and startup ordering problems, protocol sniffing, pod-IP passthrough complexity and per-pod proxy overhead. In exchange, NetworkPolicy must allow 15008, ztunnel is a shared per-node failure and upgrade domain that drops connections, and EnvoyFilter-based Redis proxying is gone.

### Cited Findings
- Sidecar-era StatefulSet issues needed the Istio 1.10 change for apps that bind to the pod IP. — [Istio 1.10 blog](https://istio.io/blog/2021/statefulsets-made-easier/)
- Sidecar sniffing breaks server-first protocols under PERMISSIVE; ambient does not sniff. — [Conf42 slides](https://conf42.github.io/static/slides/Conf42%20Kube%20Native%202023%20-%20Abdel%20Sghiouar.pdf)
- Sidecar Redis Cluster support via EnvoyFilter Redis proxy had no ambient equivalent. — [Tetrate/Houzz](https://tetrate.io/blog/scaling-redis-in-ambient-mesh-with-envoy-gateway)
- Resource costs (Istio 1.24): sidecar about 0.20 vCPU and 60 MB per pod vs ztunnel about 0.06 vCPU and 12 MB per node. — [Istio perf](https://istio.io/docs/ops/deployment/performance-and-scalability/)

### Inferences
- Sidecar mode lets you upgrade the proxy per pod through a Valkey rolling restart that the operator controls. In ambient, ztunnel upgrades are node-scoped and outside the operator's control. The operator's failover logic must tolerate them.

### Gaps
- I did not verify the current (1.32) sidecar behavior for headless services and pod-IP traffic in this pass.
