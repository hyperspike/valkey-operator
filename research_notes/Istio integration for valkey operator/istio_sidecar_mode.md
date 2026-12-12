# Redis/Valkey (Cluster, Replication, Sentinel) under Istio Sidecar Mode — known problems, root causes, recommended configuration (as of Dec 2026)

## Protocol selection: port naming, appProtocol, sniffing, the Envoy Redis filter, client-first vs server-first

### Takeaway
Name/appProtocol the Valkey ports `tcp` (e.g. `tcp-valkey`, `tcp-cluster-bus`, or `appProtocol: tcp`). Do NOT use `redis` as the port name/appProtocol: it is "experimental" in Istio, and if istiod has `PILOT_ENABLE_REDIS_FILTER=true` it swaps the TCP proxy for Envoy's `redis_proxy`, a command-aware, non-transparent proxy that is unsuitable for clients that need to talk to individual cluster nodes. With the default (filter off), `redis` is treated as opaque TCP, but explicit `tcp` is unambiguous. Redis/Valkey RESP is client-first, so sniffing would technically work, but explicit naming avoids sniffing delays and edge cases (protected-mode `-DENIED` is sent server-first).

### Cited Findings
- Istio declares protocol through the port name `<protocol>[-<suffix>]` or `appProtocol` (Kubernetes 1.18+). When both are set, `appProtocol` wins. — [Istio Protocol Selection](https://istio.io/latest/docs/ops/configuration/traffic-management/protocol-selection/)
- Supported protocols table: `tcp` is "opaque TCP stream". `mongo`, `mysql`, and `redis` are listed as "Experimental" for both sidecars and gateways and must be enabled through pilot env vars. If not enabled, Redis traffic is treated as opaque TCP. — [Istio Protocol Selection](https://istio.io/latest/docs/ops/configuration/traffic-management/protocol-selection/)
- Automatic protocol selection (sniffing) detects only HTTP and HTTP/2. Anything else is treated as plain TCP. Server-first protocols such as MySQL are incompatible with automatic selection. — [Istio Protocol Selection](https://istio.io/latest/docs/ops/configuration/traffic-management/protocol-selection/)
- Application requirements: both PERMISSIVE mTLS and automatic protocol selection inspect the first bytes, so they are incompatible with server-first protocols. The fix is to declare the protocol explicitly as TCP. The default server-first ports listed are SMTP 25, DNS 53, MySQL 3306, and MongoDB 27017. Redis is not listed. — [Istio Application Requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)
- `PILOT_ENABLE_REDIS_FILTER` (Boolean, default `false`): "EnableRedisFilter enables injection of `envoy.filters.network.redis_proxy` in the filter chain." (`PILOT_ENABLE_MYSQL_FILTER` is the analogue for MySQL, also default false.) — [pilot-discovery reference](https://istio.io/latest/docs/reference/commands/pilot-discovery/)
- An older copy of Istio source (`pilot.go`, mirrored) says the outbound Redis filter is injected when the service port is named `redis`. — [googlesource mirror of pilot/pkg/features/pilot.go](https://apache.googlesource.com/dubbo-go-pixiu/+/5f11e91fc461cde08eb9122a27bf21a94bb60565%5E/pilot/pkg/features/pilot.go) (secondary mirror; the code may have changed since)
- Envoy `redis_proxy` behavior:
  - It discovers topology by periodically sending `CLUSTER SLOTS` to a random node.
  - It "supports only commands that can be reliably hashed to a server", plus exceptions such as AUTH, PING, ECHO, and INFO. INFO is aggregated across shards.
  - Unknown commands return `ERR unknown command`. SUBSCRIBE does not appear in the supported list.
  - Transactions go to the node of the first key and are not redirected.
  - MOVED/ASK redirects are followed only if `enable_redirection` is set. Hostname redirects are returned to the client unless `dns_cache_config` is configured.
  - Envoy describes itself as a "best-effort cache" that does not keep a globally consistent view of membership.
  - [Envoy Redis architecture overview](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/other_protocols/redis)
- History: istio/istio #12139 (opened 2019-02-27, Istio 1.1 RC) reported that a Redis client could not connect when sidecars were on both sides and the Service port was named `redis`. Renaming it to `tcp` fixed it. Maintainers suspected an incompatibility between the Envoy Redis filter and client libraries. Fixed by PR #12236, "Disable the Redis network filter" (merged 2019-03-05), which is why the filter has been opt-in ever since. — [istio/istio#12139](https://github.com/istio/istio/issues/12139)
- An Istio forum thread reports that AUTH failed with a REDIS-protocol ServiceEntry. The advice was to switch the protocol to TCP, because Pilot's Redis filter has no option to set a password. — [discuss.istio.io: How to set password to a redis ServiceEntry](https://discuss.istio.io/t/how-to-set-password-to-a-redis-serviceentry/4623) (via search snippet)
- istio/istio #26007 (2020-07-31, Istio 1.6.5): a ServiceEntry with `REDIS`-protocol ports, no address, and `resolution: NONE` created a 0.0.0.0:6379 listener. It captured all port-6379 traffic, so `redis-cli -h 8.8.8.8` returned PONG. A maintainer called this "working as expected" (a ServiceEntry without a VIP matches all traffic on that port). Closed 2020-10-21. — [istio/istio#26007](https://github.com/istio/istio/issues/26007)
- RESP is client-first: "Clients send commands to a Redis server", and the server replies. Exceptions are Pub/Sub, MONITOR, RESP3 push, and **protected mode**, where "Redis unconditionally sends a `-DENIED` reply, regardless of whether the client writes to the socket." The cluster bus "uses a different binary protocol". — [Redis protocol spec (RESP)](https://redis.io/docs/latest/develop/reference/protocol-spec/)

### Inferences
- Valkey data-port traffic (RESP) is client-first, so it is compatible with PERMISSIVE mode and sniffing in principle. The operator should still emit explicit `tcp-*` names or `appProtocol: tcp` on every Service port (client port, cluster bus port, sentinel port) to avoid the experimental `redis` path and sniffing timeouts.
- Envoy `redis_proxy` turns Envoy into a cluster-aware proxy that answers CLUSTER SLOTS/NODES and aggregates INFO. That is incompatible with cluster-aware clients and operators that expect to talk to a specific node: admin commands like CLUSTER MEET, CLUSTER FAILOVER, and CLUSTER ADDSLOTS are not in the documented supported set, so they would get `ERR unknown command`. The operator should never name ports `redis`/`valkey`-as-protocol, and should document that `PILOT_ENABLE_REDIS_FILTER` must remain false.
- Avoid shipping ServiceEntries for Redis/Valkey without addresses on well-known ports (lesson from #26007).

### Gaps
- No found primary source (Istio issue or docs) that explicitly documents MOVED/ASK breakage under `PILOT_ENABLE_REDIS_FILTER` with Redis Cluster. The conclusion is inferred from the Envoy docs plus #12139.
- I did not find whether Istio recognizes `valkey` as a port-name prefix. Unknown prefixes are presumably treated as unnamed and sniffed. Not verified.
- The cluster-bus binary protocol's "who sends first" was not verified from a source. The connecting node sends the first PING/MEET, so it is likely client-first. That is an inference.

## Cluster bus port (client port + 10000), pod-IP traffic, headless services, StatefulSets, STRICT mTLS

### Takeaway
Valkey Cluster nodes gossip to each other by announced pod IP on port+10000. Istio only applies mTLS and endpoint-aware routing to pod-IP traffic when that IP:port is an endpoint of a known Service, typically a headless Service whose `port == targetPort`. Otherwise the client sidecar sends it via `PassthroughCluster` in plaintext, and a STRICT server rejects it. The Istio maintainer position is that "Istio effectively doesn't support 'to pod' traffic". So the operator must declare BOTH the client port and the bus port (named `tcp-*`, `port == targetPort`) on a headless Service selecting all nodes, or exclude the bus port from interception.

### Cited Findings
- "Traffic to a pod IP will not get the full Istio functionality including mTLS encryption, traffic routing, and telemetry" (direct pod calls bypass Service-based routing). — [Istio Application Requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)
- Maintainer howardjohn (istio/istio Discussion #50947, 2024-05-09, accepted answer): "Istio effectively doesn't support "to pod" traffic". It "essentially happens to work in some cases". In that case, the Service remapped port 80 to targetPort 9898, so pod-IP calls went to PassthroughCluster and were blocked by STRICT mTLS. Making port equal targetPort fixed it. — [istio/istio Discussion #50947](https://github.com/istio/istio/discussions/50947)
- An Istio PR (2019) notes that strict mTLS doesn't work over passthrough, "since passthrough cluster is using ORIGIN_DST cluster type, thus we don't have TLS config on client side". It also says to make the headless service port equal to the targetPort. — [istio/istio PR #19496](https://github.com/istio/istio/pull/19496) (via search snippet)
- Istio troubleshooting docs:
  - Calling a headless-service (StatefulSet) pod by Pod IP goes through `PassthroughCluster`. For HTTP-classified ports this yields "HTTP 503 UC".
  - Fixes are to set the Host header, to name the port with a `tcp` prefix ("the protocol is explicitly specified as `tcp`", so only the TCP proxy filter is used), or to use the per-pod DNS name `web-0.nginx.default`.
  - [Istio Network Issues](https://istio.io/latest/docs/ops/common-problems/network-issues/)
- Headless-related pilot flags (both default `false`):
  - `PILOT_ENABLE_EDS_FOR_HEADLESS_SERVICES`: "for headless service in Kubernetes, pilot will send endpoints over EDS".
  - `PILOT_ENABLE_HEADLESS_FILTER_CHAIN_LISTENER`: "headless TCP services use a single wildcard listener with per-pod /32 CIDR filter chain matches".
  - [pilot-discovery reference](https://istio.io/latest/docs/reference/commands/pilot-discovery/)
- OT-CONTAINER-KIT/redis-operator #1039 (opened 2024-08-05, closed 2025-06-17 via PR #1406):
  - Under Istio, each leader knew only itself (`cluster_known_nodes:1`, `cluster_stats_messages_received:0`), and `redis-cli --cluster create` hung at "Waiting for the cluster to join".
  - The reporter's root cause was that the operator's Services exposed only 6379, not bus port 16379. Adding a `redis-bus` 16379 port fixed formation. The reporter also mentioned switching interception to TPROXY.
  - Commenters complained there was no way to set `sidecar.istio.io/inject: 'false'` on the pods.
  - [OT redis-operator#1039](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1039)
- istio/istio Discussion #49558 (2024-02-26):
  - Setup: Redis 7.2.4 Cluster with `cluster-announce-hostname` set to per-pod Service names and `cluster-preferred-endpoint-type hostname`. Cluster create hung with injection on and worked with injection off.
  - Clients could reach 6379 by hostname, but nodes could not reach each other on 16379. Disabling mTLS did not help.
  - `traffic.sidecar.istio.io/excludeInboundPorts: "16379"` plus `excludeOutboundPorts: "16379"` worked for a single cluster but not multicluster.
  - No maintainer reply. Self-closed as "answered".
  - [istio/istio Discussion #49558](https://github.com/istio/istio/discussions/49558)
- bitnami/charts #23593 (2024-02-19, closed not planned 2024-03-12): with Istio connecting two Redis clusters across regions, 6379 worked but 16379 nodes "may be unreachable". A later commenter reported a fix: `REDIS_CLUSTER_ANNOUNCE_IP`, `REDIS_CLUSTER_ANNOUNCE_PORT=6379`, `REDIS_CLUSTER_ANNOUNCE_BUS_PORT=16379`, and `REDIS_CLUSTER_DYNAMIC_IPS=no` (unverified by maintainers). — [bitnami/charts#23593](https://github.com/bitnami/charts/issues/23593)
- A bitnami/redis-cluster changelog includes a "Fix Istio issues" entry. Older chart values recommended disabling sidecar injection, and that note was removed in 6.0.0. — [redis-cluster changelog mirror](https://baptiste.is-a.dev/changelogs/bitnami/charts/redis-cluster) (secondary; via search snippet)
- spotahome/redis-operator #93: `redis-cli` using the Sentinel Service DNS worked because Istio had a listener for the Service IP, but direct pod IP did not. The suggested workaround was to create a Service for redis pods (the operator only created one for sentinel). — [spotahome/redis-operator#93](https://github.com/spotahome/redis-operator/issues/93) (via search snippet; older issue)

### Inferences
- Required operator config for cluster mode under sidecars:
  - Create a headless Service (`clusterIP: None`, `publishNotReadyAddresses: true` so bootstrapping nodes are reachable) selecting all Valkey pods. It should expose `tcp-valkey` 6379 → 6379 and `tcp-bus` 16379 → 16379, with port == targetPort.
  - This gives Istio endpoint knowledge for every pod IP:port, so sidecars apply auto-mTLS (ISTIO_MUTUAL) instead of plaintext PassthroughCluster. STRICT then works.
- If the bus port is not declared in any Service:
  - Outbound bus traffic from a sidecar goes to PassthroughCluster in plaintext.
  - Under STRICT the receiving sidecar rejects it (the node shows `cluster_stats_messages_received:0`).
  - Under PERMISSIVE it likely works, but unencrypted.
- Auto-mTLS only applies when the destination is a known endpoint with a sidecar. That is the case for headless-Service endpoints and not for PassthroughCluster (per #19496 and #50947).
- The alternative is to exclude 16379 inbound and outbound via annotations. That is simpler and robust, but the bus traffic is then plaintext and outside the mesh. Pair it with Valkey native TLS (`tls-cluster yes`) if encryption is required.
- Hostname-based announce (`cluster-announce-hostname`) did not help in #49558. Pod-IP announce plus a headless Service is the better-trodden path.

### Gaps
- No primary Istio doc explicitly states that "headless service endpoints get per-endpoint listeners and auto-mTLS". The evidence is the PR #19496 snippet and maintainer comments. Behavior with `PILOT_ENABLE_HEADLESS_FILTER_CHAIN_LISTENER` was not tested.
- The content of OT redis-operator PR #1406 (the fix for #1039) was not verified.
- Multicluster Redis Cluster under Istio has no known working recipe in the sources found.

## Inbound: apps must listen on pod IP / 0.0.0.0 (Istio 1.10+), and source-IP effects (127.0.0.6)

### Takeaway
Since Istio 1.10 the sidecar forwards inbound traffic to the app on the pod's `eth0` IP, not `lo`. Valkey must `bind` to `0.0.0.0`/`::` or `* -::*`, not `127.0.0.1` only. A related, still-open gotcha: behind a sidecar, Valkey sees inbound connections coming from `127.0.0.6` (Envoy's inbound passthrough source), not the peer pod IP. This corrupts anything derived from the connection's source address, such as `INFO replication` replica IPs and the replica addresses Sentinel discovers. Set `replica-announce-ip` (and `cluster-announce-ip`) to the pod IP explicitly.

### Cited Findings
- "Starting with Istio 1.10, the networking behavior is changed to align with the standard behavior present in Kubernetes": Envoy forwards to the app on `eth0`, not `lo`. Apps bound only to localhost on a Service port become unreachable. `istioctl experimental precheck` detects such pods. Workarounds are binding to `0.0.0.0`/`::`, a Sidecar resource `defaultEndpoint: 127.0.0.1:PORT`, or `PILOT_ENABLE_INBOUND_PASSTHROUGH=false` ("This option will be removed in the future"). — [Istio blog: Upcoming networking changes in 1.10](https://istio.io/latest/blog/2021/upcoming-networking-changes/)
- OT-CONTAINER-KIT/redis-operator #2000 (opened 2026-12-02, **open**, backlog):
  - Environment: EKS, Kubernetes 1.35, operator v0.24.0–v0.27.0.
  - Behind the Istio sidecar, the master sees the replica's replication connection as coming from `127.0.0.6`. The preStop hook reads `INFO replication` and so sends `CLUSTER FAILOVER` to the master itself. That errors, the hook exits 0 silently, and failover waits for `cluster-node-timeout`.
  - `CLUSTER NODES` still shows real pod IPs, because they are announced.
  - The verified workaround is to set `replica-announce-ip` from the downward-API `status.podIP` (failover then took about 10 ms). The fix is in flight as PR #2011.
  - Excluding inbound 6379 also works but takes Redis out of the mesh.
  - [OT redis-operator#2000](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/2000)
- `sidecar.istio.io/interceptionMode` selects REDIRECT or TPROXY for inbound redirection. — [Istio annotations reference](https://istio.io/latest/docs/reference/config/annotations/)

### Inferences
- In REDIRECT mode (the default), source-IP preservation is lost. TPROXY mode preserves the original source IP but needs extra privileges. That is presumably why the #1039 reporter suggested TPROXY.
- An operator should always set `cluster-announce-ip`, `replica-announce-ip`, and the announce ports from the pod IP, never rely on source IP. It should use `CLUSTER NODES`/`CLUSTER SHARDS`, not `INFO replication`, to locate replicas.
- Sentinel discovers replicas from `INFO` on the master, which reports the connection-source IP unless `replica-announce-ip` is set. So the same `127.0.0.6` issue would hit Sentinel deployments.
- `protected-mode` should be off (or a password set) when binding to all interfaces, since connections now arrive on the pod IP.

### Gaps
- No Istio doc found that explicitly names `127.0.0.6` as the inbound source address. The finding comes from the OT issue.
- No source directly confirms the Sentinel + `127.0.0.6` failure. That is an inference from the mechanism.

## Startup ordering: holdApplicationUntilProxyStarts, native sidecars, Jobs, init containers

### Takeaway
Istio 1.27+ enables native sidecars by default for eligible pods (Kubernetes 1.29+, where the SidecarContainers feature is on by default; alpha in 1.28). `istio-proxy` becomes an init container with `restartPolicy: Always`. This fixes the three classic problems for operators: app-before-proxy startup races, init containers that need network, and Jobs that never complete. On older Istio or with native sidecars off, use `holdApplicationUntilProxyStarts: true`.

### Cited Findings
- Istio 1.27 upgrade notes: "Native sidecars are now enabled by default for eligible pods." "This changes `istio-proxy` from a container to an init container." They warn of compatibility issues with "other mutating webhooks or controllers in your cluster that expect to modify the `istio-proxy` as a regular container." — [Istio 1.27 Upgrade Notes](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/upgrade-notes/)
- `ENABLE_NATIVE_SIDECARS`: type String, default `auto`. "If set to true, use Kubernetes native sidecar container support. Requires SidecarContainer feature flag. Set to auto to automatically enable for supported scenarios." — [pilot-discovery reference](https://istio.io/latest/docs/reference/commands/pilot-discovery/)
- The per-pod annotation `sidecar.istio.io/nativeSidecar` "Takes precedence over the ENABLE_NATIVE_SIDECARS environment variable." — [Istio annotations reference](https://istio.io/latest/docs/reference/config/annotations/)
- Kyma's docs give a different timeline: 1.28 as upstream default. — [Kyma docs](https://marco-porru.github.io/kyma/external-content/istio/docs/user/00-20-istio-proxy-as-native-sidecar.html) (conflicts with upstream 1.27 notes; upstream is authoritative)
- The native sidecars blog (John Howard, 2023-08-15, Istio 1.19 beta, Kubernetes 1.28 alpha `SidecarContainers` gate) lists the problems solved:
  - Jobs: "Istio's container will still run and keep the pod running indefinitely".
  - "InitContainers, which run before Istio's container starts, cannot access the network".
  - App-before-proxy startup races.
  - Proxy-before-app shutdown.
  - [Istio blog: Kubernetes Native Sidecars in Istio](https://istio.io/latest/blog/2023/native-sidecars/)
- Without native sidecars, the race "can cause application containers to hang or restart if the `istio-proxy` sidecar container is not ready". The fix is `holdApplicationUntilProxyStarts: true`, set globally (`values.global.proxy.holdApplicationUntilProxyStarts`) or per pod (`proxy.istio.io/config: '{ "holdApplicationUntilProxyStarts": true }'`). — [Istio Sidecar Injection Problems](https://istio.io/latest/docs/ops/common-problems/injection/)

### Inferences
- Operator init containers that talk to the network (for example, a bootstrap container querying other nodes or the API server) fail without native sidecars, because iptables redirect is installed by istio-init/CNI but Envoy isn't running yet. Mitigations:
  - Rely on native sidecars (default on Istio ≥1.27).
  - Run the init container as UID 1337 (bypasses capture; 1337 is reserved for the proxy per [Application Requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)).
  - Use `traffic.sidecar.istio.io/excludeOutboundIPRanges` / `excludeOutboundPorts`.
- Operator-created Jobs (backup, restore, rebalance) must use native sidecars, opt out of injection (`sidecar.istio.io/inject: "false"` label), or call `curl -XPOST localhost:15020/quitquitquit` at the end.
- Operators that inspect `pod.spec.containers` to find the Valkey container, or count containers for readiness, must handle `istio-proxy` appearing in `initContainers`.

### Gaps
- No primary source found stating Istio's exact Kubernetes minimum for `auto` (assumed 1.29, where SidecarContainers became beta and on by default). Not verified.
- The `/quitquitquit` endpoint and the UID-1337 init-container workaround are from general knowledge, not fetched sources in this session.

## Out-of-mesh clients and operator; STRICT mTLS exceptions; traffic annotations

### Takeaway
The operator controller usually talks to Valkey pods by pod IP on 6379 (and sometimes 16379). With STRICT mTLS, an out-of-mesh operator gets connections reset. The options are:
1. Inject the operator into the mesh, and address pods via the headless Service with matching ports.
2. Use a workload-selected PeerAuthentication with `portLevelMtls` set to PERMISSIVE or DISABLE on 6379.
3. Exclude ports from interception with `traffic.sidecar.istio.io/excludeInboundPorts`.

### Cited Findings
- PeerAuthentication `portLevelMtls`: "These only apply when a workload selector is specified." "The port refers to the port of the workload, not the port of the Kubernetes service." The example is STRICT for `app: finance` with port 8080 DISABLE. Selector-bearing policies in the root namespace are ignored. DISABLE is unsupported in ambient. — [Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)
- Annotations:
  - `traffic.sidecar.istio.io/excludeInboundPorts` excludes ports from redirection to Envoy. It "Only applies when all inbound traffic (i.e. '*') is being redirected."
  - `excludeOutboundPorts` and `excludeOutboundIPRanges` are CIDR/port exclusions.
  - `includeInboundPorts` accepts an empty list, which "will disable all inbound redirection".
  - The `sidecar.istio.io/inject` annotation is deprecated in favor of the label.
  - [Istio annotations reference](https://istio.io/latest/docs/reference/config/annotations/)
- istio/istio #26914 (Istio 1.5.4): an external Redis on 6379 gave "Connection reset by peer" from sidecar pods. Disabling auto-mTLS fixed it. — [istio/istio#26914](https://github.com/istio/istio/issues/26914) (via search snippet; old)
- DestinationRule TLS conflict: if auto-mTLS is disabled, a DR without `tls.mode: ISTIO_MUTUAL` defaults to DISABLE and sends plaintext to an mTLS server ("Whenever you apply a DestinationRule, ensure the trafficPolicy TLS mode matches the global server configuration"). — [Istio Network Issues](https://istio.io/latest/docs/ops/common-problems/network-issues/)

### Inferences
- The recommended operator default is to generate, optionally, a PeerAuthentication selecting the Valkey pods. It would set `portLevelMtls` PERMISSIVE on 6379 (and on 16379 if the operator or external tools hit the bus) when the operator itself is not meshed. Note that portLevelMtls keys on the container port.
- PERMISSIVE is safe for RESP because RESP is client-first. With protected mode enabled, though, the server-first `-DENIED` may interfere with sniffing.
- `excludeInboundPorts` removes Istio L4 authorization and telemetry for that port. Prefer PeerAuthentication port exceptions when mesh policy matters.

### Gaps
- No 2024–2026 source found specifically about operator-to-Valkey connectivity under STRICT. The guidance is assembled from generic Istio docs and the OT and spotahome issues.

## Native Valkey TLS + Istio mTLS; performance overhead

### Takeaway
Running Valkey TLS inside Istio mTLS means double encryption on the wire. Istio sees the inner stream as opaque TCP, which is fine if ports are `tcp-*` (not `tls`/`https`, which would invite SNI-based routing). If you want Valkey TLS end to end instead of Istio's, exclude the ports from interception, or use PeerAuthentication DISABLE plus a DestinationRule `tls.mode: DISABLE` for that host/port. No published Redis/Valkey-specific sidecar benchmark was found. Istio's own HTTP numbers give about 0.18 ms p90 and 0.25 ms p99 added for two proxies.

### Cited Findings
- Istio 1.21.2 default config: the two sidecar proxies add about 0.182 ms (p90) and 0.248 ms (p99) latency, HTTP/1.1 with mTLS. — [Istio Performance and Scalability](https://istio.io/docs/ops/deployment/performance-and-scalability/) (via search snippet)
- An academic benchmark (arXiv 2411.02267) found that mTLS enforcement increased latency by 166% for the Istio sidecar, versus 8% for Istio Ambient, 33% for Linkerd, and 99% for Cilium. It attributes much of this to HTTP parsing. — [arXiv 2411.02267](https://arxiv.org/pdf/2411.02267) (via search snippet; HTTP workload under load, not RESP; the reported absolute P99 figures look load-dependent)
- TLS-mode server-side DISABLE "disable[s] the TLS sniffing, allowing server first protocols to be used". — [Istio Application Requirements](https://istio.io/latest/docs/ops/deployment/application-requirements/)
- Istio forum thread "Sidecar doubles connections to in-cluster Redis" exists. Its content was not read. — [discuss.istio.io](https://discuss.istio.io/t/sidecar-doubles-connections-to-in-cluster-redis/8742)

### Inferences
- For Redis-style sub-millisecond workloads, about 0.2 ms per round trip through two Envoy hops can double or triple baseline latency. On `tcp` ports Envoy does only L4 proxying (no HTTP parsing), so overhead should sit below the HTTP figures. Pipelining amortizes it.
- The cluster bus (gossip, replication streams) also traverses both sidecars. Large full-sync RDB transfers will pass through Envoy, adding CPU on the proxy.
- Choosing between Istio mTLS and Valkey TLS:
  - Istio mTLS gives identity, AuthorizationPolicy, and rotation for free.
  - Valkey TLS is needed for clients outside the mesh, and for the bus when excluded from interception.
  - Running both is legal but wasteful.

### Gaps
- No RESP/Valkey-specific sidecar benchmark found (2023–2026).
- No authoritative source found on configuring DestinationRule `tls.mode: DISABLE` with app TLS for Redis specifically.
- The "Sidecar doubles connections" thread was not fetched.
