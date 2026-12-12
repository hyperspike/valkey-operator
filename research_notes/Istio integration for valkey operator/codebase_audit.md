# Codebase audit: hyperspike valkey-operator vs. Istio (sidecar and ambient)

All citations are `path:line` in the repo at commit `0311c42` (main, 2026-12-12). Paths are relative to the repo root `/Users/dan/code/hyperspike/valkey-operator`. Istio behavior described under "Inferences" is general Istio knowledge and is NOT verified against Istio docs in this note (other researchers cover Istio itself).

## 1. What resources does the operator create, and on which ports?

### Takeaway
Per Valkey CR: one StatefulSet (valkey + optional "metrics" exporter container), a ClusterIP client Service (6379 only), a headless Service (6379 **and** 16379 bus, publishNotReadyAddresses), a headless metrics Service (9121), optional per-shard external Services (6379+16379) or an Envoy proxy Deployment + LoadBalancer Service, a PDB, ServiceAccount, ConfigMap, Secret(s), cert-manager Certificates, optional ServiceMonitor, optional NetworkPolicy. No Jobs. No port sets `appProtocol`; port names are `tcp-valkey`, `tcp-valkey-bus`, `valkey-metrics`.

### Cited Findings
- Port constants: client `ValkeyPort = 6379`; port names `PortName = "tcp-valkey"`, `BusPortName = "tcp-valkey-bus"`, `metricsPortName = "valkey-metrics"` — [internal/resources/names.go:34,43-45](internal/resources/names.go)
- Client Service `<name>`: type ClusterIP, single port `tcp-valkey` 6379→targetPort `tcp-valkey`; bus port NOT declared — [internal/resources/services.go:31-52](internal/resources/services.go)
- Headless Service `<name>-headless`: `ClusterIP: None`, `PublishNotReadyAddresses: true`, ports `tcp-valkey` 6379 and `tcp-valkey-bus` 16379 — [internal/resources/services.go:55-83](internal/resources/services.go)
- Metrics Service `<name>-metrics`: headless, port `valkey-metrics` 9121, no publishNotReadyAddresses — [internal/resources/services.go:86-112](internal/resources/services.go)
- External per-shard Service `<name>-external-<i>`: type from `spec.externalAccess.type`, ports 6379 and 16379, selector `apps.kubernetes.io/pod-index=<i>`, annotations from `spec.externalAccess.loadBalancer.annotations` — [internal/resources/services.go:115-149](internal/resources/services.go)
- Proxy Service `<name>-proxy`: type LoadBalancer, port 6379 only, selects `component=valkey-proxy`; annotations from `spec.externalAccess.proxy.annotations` — [internal/resources/services.go:152-178](internal/resources/services.go)
- No `appProtocol`/`AppProtocol` anywhere in `internal/` or `api/` (grep returned nothing).
- StatefulSet: `ServiceName: <name>-headless`, `PodManagementPolicy: Parallel`, `EnableServiceLinks: false`, `HostNetwork: false`, `AutomountServiceAccountToken: false` — [internal/resources/statefulset.go:65-91](internal/resources/statefulset.go)
- Valkey container ports: `tcp-valkey` 6379 and `tcp-valkey-bus` 16379 — [internal/resources/statefulset.go:163-172](internal/resources/statefulset.go)
- Exporter container `metrics` (image = operator's sidecar image, command `/sidecar daemon`), port `valkey-metrics` 9121, added when `spec.prometheus || spec.serviceMonitor` — [internal/resources/containers.go:30-67](internal/resources/containers.go); [internal/resources/statefulset.go:397-399](internal/resources/statefulset.go)
- Optional init container `volume-permissions` (chown only, runs as root uid 0, no network) when `spec.volumePermissions` — [internal/resources/statefulset.go:309-338](internal/resources/statefulset.go)
- Children applied per reconcile: ClientService, HeadlessService, MetricsService, ConfigMap, ServiceAccount, ServiceMonitor, PDB, password Secret — [internal/controller/children.go:70-190](internal/controller/children.go)
- PDB: `MaxUnavailable: 1` — [internal/resources/poddisruptionbudget.go:28-30](internal/resources/poddisruptionbudget.go)
- ServiceMonitor endpoint: `Port: valkey-metrics`, no scheme/TLS config (plain HTTP) — [internal/resources/servicemonitor.go:40-50](internal/resources/servicemonitor.go)
- No Kubernetes Jobs: no `batchv1` import in `internal/` or `cmd/` (grep returned nothing).
- Envoy proxy Deployment (`externalAccess.type: Proxy`, the default type): container `envoy`, image default `envoyproxy/envoy:v1.40.2`, port 6379; Envoy admin listener `0.0.0.0:8001` (no Service) — [internal/resources/proxy.go:219-262](internal/resources/proxy.go); [internal/resources/proxy.go:169-174](internal/resources/proxy.go); [internal/resources/names.go:36](internal/resources/names.go)
- External access type enum `LoadBalancer;Proxy`, default `Proxy` — [api/v1/valkey_types.go:436-446](api/v1/valkey_types.go)
- Operator manager Deployment: ports 8443 (`https`, metrics) and 8081 (`health`), HTTP probes `/healthz` and `/readyz` on 8081 — [config/manager/manager.yaml:59-92](config/manager/manager.yaml)

### Inferences
- Istio protocol selection: `tcp-valkey` and `tcp-valkey-bus` begin with the `tcp` prefix, so Istio should treat them as opaque TCP (good). `valkey-metrics` has no recognized prefix and no `appProtocol`, so Istio would fall back to protocol sniffing on 9121 (it is HTTP, so sniffing should work, but an explicit `http-metrics` name or `appProtocol: http` would be cleaner).
- The bus port 16379 IS declared, but only on the headless Service (and external Services), not on the client ClusterIP Service. Since all bus traffic is pod-IP to pod-IP (see Q3), the headless Service's endpoints are what Istio uses to know these are in-mesh workloads.
- The headless Service publishes not-ready addresses; Istio sidecar must route to not-ready pods during bootstrap (bus gossip before readiness).

### Gaps
- Proxy Deployment probes were not inspected in detail (no `Probe` hits in lines 240-300 of proxy.go, suggesting none are set).

## 2. How does Valkey announce itself and what does it bind to?

### Takeaway
Valkey binds all interfaces (`bind * -::*`). By default (no TLS) nodes announce nothing explicitly and use `cluster-preferred-endpoint-type ip`, so Valkey learns its own and peers' IPs from sockets. With TLS (or `clusterPreferredEndpointType: hostname`) it adds `--cluster-announce-hostname $(POD_NAME).<name>-headless.<ns>.svc.<domain>`, but still no `cluster-announce-ip`. Only external LoadBalancer access and global-LB mode set `cluster-announce-ip` (to LB IPs).

### Cited Findings
- `bind * -::*` and `protected-mode yes` in the config template (anonymous auth passes `--protected-mode no`) — [internal/resources/scripts/valkey.conf:85,109](internal/resources/scripts/valkey.conf); [internal/resources/statefulset.go:416-421](internal/resources/statefulset.go)
- `cluster-port` and `cluster-announce-*` are left commented (defaults): bus = port+10000 = 16379 — [internal/resources/scripts/valkey.conf:1592,1733,1762-1789](internal/resources/scripts/valkey.conf)
- `cluster-preferred-endpoint-type {{ endpointType }}`; `resolveEndpointType` returns `hostname` if TLS, else `spec.clusterPreferredEndpointType`, else `ip` — [internal/resources/scripts/valkey.conf:1750](internal/resources/scripts/valkey.conf); [internal/resources/config.go:36-44](internal/resources/config.go)
- Command adds `--cluster-announce-hostname $(POD_NAME).<name>-headless.<ns>.svc.<clusterDomain>` only when not standalone and endpoint type is hostname; global members announce `$(POD_NAME).<localDomain>` — [internal/resources/statefulset.go:414-440](internal/resources/statefulset.go)
- Global LB mode: shell wrapper reads LB IP from a ConfigMap and passes `--cluster-announce-ip` and `--replica-announce-ip` — [internal/resources/statefulset.go:448-458](internal/resources/statefulset.go)
- External LoadBalancer access: operator `CONFIG SET cluster-announce-ip <LB IP>` on each pod at runtime — [internal/controller/valkey_controller.go:365-417](internal/controller/valkey_controller.go)
- `replica-announce-ip` is not set outside global-LB mode (only occurrence is statefulset.go:455).

### Inferences
- **Likely sidecar-mode breakage:** with no `cluster-announce-ip`, Valkey records a peer's address from the TCP connection. In Istio sidecar mode (1.10+), inbound connections are re-originated by Envoy to the app from source `127.0.0.6`, so a node that learns a peer from an inbound MEET/gossip connection may record it as `127.0.0.6`. Similarly a primary would see replicas as `127.0.0.6` in `INFO replication`. This is the classic Redis-cluster-on-Istio failure mode; mitigation candidates are setting `cluster-announce-ip $(POD_IP)` / `replica-announce-ip $(POD_IP)` via the downward API, or excluding 6379/16379 from interception (`traffic.sidecar.istio.io/excludeInboundPorts`). Needs verification against Istio docs and a test.
- `bind *` means Valkey also accepts on loopback, which is what Istio sidecar inbound forwarding (to pod IP) and the exec probes (to localhost) need; no `bind 127.0.0.1`/pod-IP-only hazard.
- Ambient mode (ztunnel) preserves source pod IPs for in-mesh traffic, so the 127.0.0.6 issue should not apply there.

### Gaps
- Exact Valkey source-code behavior for how a node derives a peer IP on MEET (header `myip` vs socket peer name) was not checked in this audit.

## 3. How does the operator connect to Valkey, and how do pods talk to each other?

### Takeaway
The operator dials each pod directly by **pod IP:6379** (`Status.PodIP`) with a single-node client, TLS with `ServerName: <name>` when TLS is on. It drives topology with `CLUSTER MEET <podIP> 6379` (bus 16379 implied), `CLUSTER REPLICATE`, `CLUSTER FAILOVER`, `CONFIG SET`. Pods talk pod-to-pod on 16379 (gossip) and 6379 (replication). The preStop hook connects from inside the pod to a replica IP taken from `INFO replication`. No init container makes network calls.

### Cited Findings
- `getClient` builds a single-node client to an exact address (`ForceSingleClient`), deliberately never cluster-mode because advertised endpoints may be stale — [internal/controller/session.go:113-133](internal/controller/session.go)
- Pods are observed by `Status.PodIP`; dial address `net.JoinHostPort(n.IP, port)` — [internal/controller/session.go:147-171](internal/controller/session.go); [internal/cluster/snapshot.go:77-80](internal/cluster/snapshot.go)
- Other pod-IP dials: password rotation [internal/controller/passwordrotation.go:182-220](internal/controller/passwordrotation.go); persistence [internal/controller/persistence.go:432-435](internal/controller/persistence.go)
- Stream group reaper dials the client Service DNS `<name>.<ns>.svc:6379` — [internal/controller/streamgroup.go:351-353](internal/controller/streamgroup.go)
- Client options: dial timeout, write timeout, password, and with TLS a `tls.Config{RootCAs: CA from secret, ServerName: valkey.Name, MinVersion TLS1.2}` — [internal/controller/valkey_controller.go:322-363](internal/controller/valkey_controller.go)
- MEET: `ClusterMeet().Ip(ip).Port(port)` with the peer's pod IP and 6379 — [internal/cluster/conn.go:173-174](internal/cluster/conn.go); [internal/controller/topology.go:131](internal/controller/topology.go); [internal/controller/surge.go:391](internal/controller/surge.go)
- Meet planning matches by node ID and pod IP; `StaleAddress` flags a peer listed under an address other than its pod IP and triggers a re-MEET ("Only meaningful when nodes announce their pod IPs") — [internal/cluster/topology.go:27-53](internal/cluster/topology.go); [internal/cluster/node.go:115-124](internal/cluster/node.go)
- `CLUSTER REPLICATE`, `CLUSTER FAILOVER [TAKEOVER]` — [internal/cluster/conn.go:181-190](internal/cluster/conn.go)
- Global (multi-cluster): operator resolves seed hostnames itself and MEETs the first IP; reads other members' nodes directly — [internal/controller/global.go:725-750](internal/controller/global.go); [internal/controller/global.go:1040-1052](internal/controller/global.go)
- preStop hook: queries `localhost`, parses `slaveN:ip=...,port=...` from `INFO replication`, then runs `valkey-cli -h <replica ip> -p <port> CLUSTER FAILOVER` and polls `ROLE` until deadline — [internal/resources/scripts/prestop.sh:33-91](internal/resources/scripts/prestop.sh)
- preStop deadline = `VALKEY_PRESTOP_FAILOVER_WAIT` = min(30, grace/2); default grace 60s — [internal/resources/statefulset.go:495-511](internal/resources/statefulset.go)
- Only init container is `volume-permissions` (chown, no network) — [internal/resources/statefulset.go:309-338](internal/resources/statefulset.go); `sidecar bootstrap` subcommand only sets volume permissions — [cmd/sidecar/bootstrap.go:8-15](cmd/sidecar/bootstrap.go)
- Existing audit explicitly flags Istio preStop risk: "complements or replaces `prestop.sh`, which also avoids OT's Istio preStop failure (OT #2000) and matters given open issue #458" — [reports/Kubernetes operator best practices audit.md:203](reports/Kubernetes%20operator%20best%20practices%20audit.md); tracked as issue #497 (gh issue view 497).

### Inferences
- **Sidecar mode, operator side:** if the operator namespace is injected, its outbound pod-IP:6379 connections go through its sidecar; with Valkey pods in the mesh under STRICT mTLS this should work (pod IPs are headless-Service endpoints). If the operator is NOT in the mesh and Valkey pods are STRICT, every operator dial fails (plaintext to an mTLS-only port) unless PERMISSIVE or a PeerAuthentication port exception is used.
- **Sidecar mode, preStop:** the replica IP in `INFO replication` may be `127.0.0.6` (see Q2), making `CLUSTER FAILOVER` hit the primary itself and fail silently (the script exits 0 on errors), so graceful failover is lost. Also istio-proxy may begin draining when the pod is deleted, concurrently with preStop, breaking the outbound call to the replica unless `holdApplicationUntilProxyStarts`/`EXIT_ON_ZERO_ACTIVE_CONNECTIONS`/drain settings are tuned; this matches the OT-redis-operator #2000 failure cited by the audit.
- **Startup ordering:** no init container makes network calls, so the "init container before sidecar" hazard does not apply. The main container gets topology from the operator (MEET), not from a startup script, so pod readiness does not depend on outbound calls at boot. `holdApplicationUntilProxyStarts` is still advisable since Valkey begins gossip as soon as it is MEETed.
- **Ambient mode:** pod-IP dials, MEET and gossip are plain L4 TCP and are captured by ztunnel; with source IPs preserved this should work, subject to NetworkPolicy allowing HBONE 15008 (Q7).
- **Global/multi-cluster:** CLUSTER MEET by raw pod IP across clusters assumes flat pod networking (Cilium ClusterMesh) or LoadBalancer IPs; Istio multi-network (east-west gateway) would not carry raw pod-IP Valkey bus traffic.

### Gaps
- Did not test behavior in a live mesh; `127.0.0.6` impact is inferred.

## 4. TLS: native Valkey TLS and could it be disabled under mesh mTLS?

### Takeaway
Native TLS is opt-in via `spec.tls` (default false) and requires cert-manager (`issuerRef`/`certIssuer`). With TLS on, plaintext is disabled (`port 0`), TLS is served on 6379, and `tls-cluster yes` + `tls-replication yes` encrypt the bus and replication. Client certs are not required (`tls-auth-clients no`). TLS off is already the default, so relying on mesh mTLS needs no code change.

### Cited Findings
- `TLS bool` default false; `IssuerRef`/`CertIssuer`/`CertIssuerType` (cert-manager) — [api/v1/valkey_types.go:82-103](api/v1/valkey_types.go)
- TLS config block: `port 0`, `tls-auth-clients no`, `tls-cluster yes` (non-standalone), `tls-replication yes`, `tls-port 6379`, cert paths under `/etc/valkey/certs`, `tls-auto-reload-interval 60` — [internal/resources/scripts/valkey.conf:191-205](internal/resources/scripts/valkey.conf)
- Pod mounts Secret `<name>-tls` and sets TLS env vars — [internal/resources/statefulset.go:339-375](internal/resources/statefulset.go)
- Server Certificate: CN `<name>.<ns>.svc`, DNS SANs for client/headless Services and wildcard `*.<name>-headless...` (plus surge), IP SAN `127.0.0.1` only (no pod IPs) — [internal/resources/certificates.go:30-62](internal/resources/certificates.go)
- TLS forces hostname endpoint type — [internal/resources/config.go:36-39](internal/resources/config.go)
- Exporter with TLS uses `rediss://localhost:6379` and `REDIS_EXPORTER_SKIP_TLS_VERIFICATION=true` — [internal/resources/containers.go:92-122](internal/resources/containers.go)
- Proxy: downstream TLS with `require_client_certificate: false # @TODO mtls auth`, upstream TLS to pods with CA — [internal/resources/proxy.go:64-100](internal/resources/proxy.go)
- Open issue #499 "Optional mTLS with client-cert to ACL user mapping" (gh issue view 499).

### Inferences
- With mesh mTLS, `spec.tls: false` is the natural pairing; native TLS on top yields double encryption but should still work because Istio treats `tcp-` ports as opaque TCP.
- Mesh mTLS does not give Valkey-level client identity (ACL mapping), so #499 remains relevant independent of Istio.

### Gaps
- None identified within the codebase.

## 5. Probes

### Takeaway
All Valkey pod probes and the preStop hook are `exec` (shell scripts running `valkey-cli -h localhost`), so Istio's HTTP probe rewriting does not apply and they are not intercepted. Only the operator manager uses HTTP probes.

### Cited Findings
- Liveness: exec `/scripts/ping_liveness_local.sh 5` — [internal/resources/statefulset.go:173-188](internal/resources/statefulset.go)
- Readiness: exec `/scripts/ping_readiness_local.sh 1` (PING, CLUSTER INFO, INFO, CLUSTER NODES) — [internal/resources/statefulset.go:192-207](internal/resources/statefulset.go)
- No startupProbe on the valkey container (none in statefulset.go:163-244).
- Scripts use `valkey-cli -h localhost -p $VALKEY_PORT_NUMBER` — [internal/resources/scripts/ping_liveness_local.sh:7-9](internal/resources/scripts/ping_liveness_local.sh); [internal/resources/scripts/ping_readiness_local.sh:9-11,60,78](internal/resources/scripts/ping_readiness_local.sh)
- preStop: exec `/scripts/prestop.sh` — [internal/resources/statefulset.go:156-162](internal/resources/statefulset.go)
- Manager: `httpGet /healthz` and `/readyz` on 8081 — [config/manager/manager.yaml:84-92](config/manager/manager.yaml)

### Inferences
- Exec probes to localhost bypass both sidecar iptables (loopback, not redirected for inbound) and ztunnel; no ambient kubelet-SNAT (169.254.7.127) NetworkPolicy concern for the Valkey pods.
- If the operator namespace is injected, its HTTP probes get rewritten by Istio to the 15020 agent, which is standard and expected to work.

### Gaps
- Exporter container and envoy proxy container have no probes seen.

## 6. Metrics exporter and Prometheus scraping

### Takeaway
The exporter is an in-pod container named `metrics` listening on `:9121` (plain HTTP by default), scraping Valkey on `127.0.0.1:6379`/`localhost`. Prometheus scrapes via the headless `<name>-metrics` Service, through a ServiceMonitor with no TLS config.

### Cited Findings
- Exporter env `VALKEY_ADDR=valkey://127.0.0.1:6379`, `VALKEY_EXPORTER_WEB_LISTEN_ADDRESS=:9121` — [internal/resources/containers.go:46-54](internal/resources/containers.go)
- Daemon listen default `:9121`, scrape default `redis://localhost:6379`; HTTPS only if server cert flags set — [cmd/sidecar/daemon.go:97,112,243-257](cmd/sidecar/daemon.go)
- ServiceMonitor: `Port: valkey-metrics`, no scheme/tlsConfig — [internal/resources/servicemonitor.go:40-50](internal/resources/servicemonitor.go)
- No `prometheus.io/*` scrape annotations are generated (grep of resources/controller returned none).

### Inferences
- Under sidecar STRICT mTLS, a Prometheus outside the mesh scraping 9121 would fail unless 9121 gets a PERMISSIVE port-level PeerAuthentication or Prometheus uses Istio certs; Istio's metrics merging (15020) only applies to `prometheus.io` annotations, which the operator does not set.
- The container name `metrics` is generic; no conflict with `istio-proxy`.
- The operator does not set `kubectl.kubernetes.io/default-container` on Valkey pods; with an injected sidecar, `kubectl exec/logs` without `-c` might pick an unexpected container (Istio injection itself sets default-container annotation to the first app container, so probably fine).

### Gaps
- None.

## 7. NetworkPolicies vs Istio ports

### Takeaway
Optional, ingress-only policies (Kubernetes, Calico or Cilium) allowing exactly TCP 6379, 16379 and (if metrics enabled) 9121. HBONE 15008 (ambient), 15090/15020 (sidecar metrics/health), and 15006/15001 are not allowed, so enabling `spec.networkPolicy` in ambient mode likely blocks all in-mesh traffic to Valkey pods.

### Cited Findings
- Constants `valkeyBusPort = 16379`, `metricsPort = 9121` — [internal/controller/networkpolicy.go:49-50](internal/controller/networkpolicy.go)
- Policy off unless `spec.networkPolicy.enabled`; default type Kubernetes — [internal/controller/networkpolicy.go:70-79](internal/controller/networkpolicy.go)
- Rules: own pods on 6379+16379; operator namespace (`kubernetes.io/metadata.name`) on 6379; clients (default: all pods in namespace) on 6379; metrics (default: all namespaces) on 9121; open 6379+16379 to all for external LB/global — [internal/controller/networkpolicy.go:97-127,161-187](internal/controller/networkpolicy.go)
- `PolicyTypes: [Ingress]` only (no egress restriction) — [internal/controller/networkpolicy.go:185](internal/controller/networkpolicy.go)
- Calico and Cilium variants use the same port set — [internal/controller/networkpolicy.go:262-288,387-406](internal/controller/networkpolicy.go)
- Proxy pods are not selected by the policy — [internal/controller/networkpolicy.go:128-130](internal/controller/networkpolicy.go)
- `Clients`/`Metrics` peers are user-configurable but ports are not — [api/v1/valkey_types.go:506-524](api/v1/valkey_types.go)

### Inferences
- **Ambient breakage (high confidence on the code side):** in ambient, ztunnel delivers in-mesh traffic to the destination pod on port 15008 (HBONE); a policy allowing only 6379/16379/9121 would drop it. A fix would be an optional extra port list or an `istio`/`mesh` toggle adding 15008.
- **Sidecar mode:** NetworkPolicy evaluates the original destination port (6379/16379) before iptables redirection, so the sidecar case mostly works; Prometheus scraping Envoy stats (15090) or merged metrics (15020) would be blocked.
- Policies are ingress-only, so nothing blocks egress to istiod (15012) or to peers.

### Gaps
- Not verified in a live ambient cluster.

## 8. Can users set pod annotations/labels (sidecar.istio.io/inject, istio.io/dataplane-mode, proxy.istio.io/config)?

### Takeaway
There is no `podAnnotations`/`podLabels`/podTemplate field. Instead, the Valkey CR's own `metadata.labels` and `metadata.annotations` are copied (minus `applyset.kubernetes.io/*`) onto the StatefulSet pod template, so Istio annotations/labels can be set indirectly by annotating/labeling the CR. Labels also propagate to every child (Services, Certificates, etc.); annotations go only to the Valkey pod template. The Envoy proxy pods get CR labels but not CR annotations.

### Cited Findings
- `Labels(valkey)` copies all CR labels except applyset ones, then sets app.kubernetes.io/name/instance/component — [internal/resources/names.go:96-114](internal/resources/names.go)
- `annotations(valkey)` copies CR annotations except applyset ones — [internal/resources/names.go:116-133](internal/resources/names.go)
- Pod template `Labels: Labels(valkey)`, `Annotations: podAnnotations(valkey)` (adds a user-config hash when modules/extraConfig used) — [internal/resources/statefulset.go:74-78,466-485](internal/resources/statefulset.go)
- `podAnnotations` is the only user of `annotations()` — grep of internal/.
- Password-rotation revision annotation is added to the pod template — [internal/resources/statefulset.go:376-383](internal/resources/statefulset.go)
- Proxy Deployment pod template labels = `Labels(valkey)` with component `valkey-proxy`; `proxy.annotations` go to the Service only — [internal/resources/proxy.go:219-247](internal/resources/proxy.go); [internal/resources/services.go:174-176](internal/resources/services.go)
- Pod-level spec fields available: tolerations, nodeSelector, affinity, topologySpreadConstraints, resources, exporterResources, imagePullSecrets, terminationGracePeriodSeconds, platformManagedSecurityContext — [api/v1/valkey_types.go:158-279](api/v1/valkey_types.go). No fields for extra containers, init containers, volumes, env, or hostAliases.
- Operator only inspects `Containers[0]` (valkey) in its own StatefulSet spec, not pod container counts, so injected sidecars should not confuse it — [internal/controller/statefulset.go:137](internal/controller/statefulset.go); [internal/controller/authconf.go:82](internal/controller/authconf.go)

### Inferences
- Users can today do `metadata.annotations: {traffic.sidecar.istio.io/excludeInboundPorts: "16379", proxy.istio.io/config: ...}` or `metadata.labels: {sidecar.istio.io/inject: "false"}` / `istio.io/dataplane-mode: none` on the Valkey CR, but labels also land on Services/Certificates/etc. (`istio.io/use-waypoint` on Services might be desired or not). Changing CR annotations rolls the StatefulSet.
- A dedicated `spec.podTemplate.metadata` (or `podAnnotations`/`podLabels`) would be cleaner and avoid label bleed to all children.

### Gaps
- Did not check whether `applyChild`/SSA would fight an Istio webhook mutating the StatefulSet template (Istio mutates Pods, not StatefulSets, so likely no conflict).

## 9. Existing mentions of Istio / mesh in code, docs, issues, git history

### Takeaway
No Istio, Linkerd or service-mesh support or tests exist. The only Istio references are the best-practices audit report and issue #497, both pointing at the preStop failure. "Mesh" in the repo means Cilium ClusterMesh for multi-cluster.

### Cited Findings
- `grep -rniE "istio|linkerd|service ?mesh|ambient|hbone"` over code/docs/tests: no hits except Envoy-proxy code and the audit report line — [reports/Kubernetes operator best practices audit.md:203](reports/Kubernetes%20operator%20best%20practices%20audit.md)
- Issue #458 "Investigate Istio integration" is OPEN with no body (gh issue list). Issue #497 body: "Complement or replace `prestop.sh` (also avoids preStop failures behind Istio, cf. #458)". Issue #499: optional mTLS with client-cert to ACL mapping.
- `git log --all -i --grep=istio`: no commits. ClusterMesh commits exist (e.g. `70e9191 test(global): two-cluster ClusterMesh e2e on minikube`).
- Docs mention ClusterMesh only — [docs/network-policies.md:43-44](docs/network-policies.md)
- e2e tests live in `test/e2e/e2e_test.go`; none reference Istio.

### Inferences
- Any Istio support would be net-new: docs page, e2e (sidecar and ambient), and likely announce-IP + NetworkPolicy changes.

### Gaps
- No gh discussions were searched.

## 10. External access / LoadBalancer / proxy features vs Istio gateways

### Takeaway
External access is via raw LoadBalancer Services (per-shard, with bus port, announce LB IP) or an operator-managed Envoy (redis_proxy filter) behind a LoadBalancer. Neither uses Istio Gateway/Gateway API; an Istio ingress gateway would be an alternative front door, and an Istio sidecar on the Envoy proxy pod would sit in front of another Envoy.

### Cited Findings
- Per-shard LoadBalancer Services expose 6379 and 16379 — [internal/resources/services.go:115-149](internal/resources/services.go); nodes then announce LB IPs — [internal/controller/valkey_controller.go:365-417](internal/controller/valkey_controller.go); NetworkPolicy opens 6379/16379 to all — [internal/controller/networkpolicy.go:114-120](internal/controller/networkpolicy.go)
- Envoy proxy: listener `0.0.0.0:6379`, `envoy.filters.network.redis_proxy`, upstream `envoy.clusters.redis` seeded with `<name>-<i>.<name>-headless.<ns>.svc:6379` and refreshing via CLUSTER SLOTS every 1s (so it then connects to whatever endpoints nodes advertise: pod IPs, or hostnames with TLS); standalone uses STRICT_DNS — [internal/resources/proxy.go:54-131](internal/resources/proxy.go)
- Proxy TLS certificate SANs include the optional `proxy.hostname` — [internal/resources/certificates.go:66-90](internal/resources/certificates.go)
- `externalDNS` flag exists — [api/v1/valkey_types.go:475](api/v1/valkey_types.go)

### Inferences
- With sidecar mode, the Envoy proxy pod's outbound to pod IPs goes through its istio-proxy; fine as TCP. Its inbound from the LoadBalancer is non-mesh traffic, which under STRICT mTLS would be rejected unless the proxy is excluded from injection or a port-level PERMISSIVE policy is set. Because proxy pods do not get CR annotations, users cannot set `sidecar.istio.io/inject: "false"` as an annotation on them (only via CR labels, which Istio also honors as a label).
- Per-shard LB mode announces LB IPs for the bus too; with sidecars, bus traffic hairpinning through an LB would arrive as non-mesh traffic.
- A natural Istio integration path would be documenting an Istio Gateway TCP route to the client Service, but cluster-mode clients need per-node reachability (MOVED redirects), so a single gateway only fits the proxy/standalone case.

### Gaps
- Did not inspect `internal/resources/globallb.go` in detail (global network LoadBalancer mode).
