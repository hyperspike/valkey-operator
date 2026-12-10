# Stateful Datastore Operator Patterns (Redis/Valkey Clustering Emphasis)

Scope: what a mature Valkey operator must get right (cluster mechanics, failover, scaling, upgrades, data safety), how reference operators (CloudNativePG, the official valkey-io/valkey-operator, OT-Container-Kit, spotahome, KubeBlocks, others) do it, and an audit checklist for hyperspike/valkey-operator. Researched 2026-12-10. Repo metadata (stars, archive status, release dates) comes from the GitHub API on that date.

## 1. Valkey/Redis Cluster mechanics an operator must handle (incl. Valkey 8/9 specifics)

### Takeaway
Node identity lives in `nodes.conf` and survives IP changes, so an operator must persist `nodes.conf` (or re-converge with CLUSTER MEET when it is lost), forget removed nodes on every peer within 60s, and respect that automatic failover needs a majority of slot-owning primaries. Valkey 9.0's atomic slot migration (`CLUSTER MIGRATESLOTS`) and `shutdown-on-sigterm failover` change the best-practice recipe for resharding and for pod termination.

### Cited Findings
**Node identity, addresses, membership**
- A node writes its ID to the node configuration file and "will use the same ID forever". Only deleting the config file or a `CLUSTER RESET` hard reset changes it. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- "It is possible for a given node to change its IP address without any need to also change the node ID". Gossip spreads the new address. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- `CLUSTER FORGET` "sets a 60 second ban which prevents a node with the same node ID from being re-added". The command must reach every remaining node inside that window, or gossip re-adds the node. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- Epochs (`currentEpoch` cluster-wide, `configEpoch` per primary) are saved to the nodes config file. On a slot ownership conflict the higher `configEpoch` wins, and duplicate configEpochs are resolved by node ID. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- Full-restart failure mode in practice: when every pod restarts and all IPs change, nodes cannot reconnect through the stale IPs in `nodes.conf`. OT-Container-Kit's history shows this repeatedly:
  - #20 "Can't sync pods IP to nodes.conf"
  - #1722 "Redis cluster fails to recover after full restart"
  - #1782 "nodes retain stale IPs after simultaneous pod restart"
  - #1952 "split-brain after full pod IP change: operator loops on 'cluster create' instead of repairing via CLUSTER MEET"
  - #1898 "nodes.conf 'myself' IP is never updated on IPv6 clusters — updateMyselfIP regex only matches IPv4"

  Sources: [OT changelog](https://ot-container-kit.github.io/redis-operator/guide/changelog.html), [issue #1952](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1952), [issue #1898](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1898), [issue #1722](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1722), [issue #1782](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1782)
- Two common workarounds: an init container that rewrites the node's own IP in `nodes.conf`, or announcing hostnames so addresses survive IP churn. — [OT changelog / community discussion via search](https://ot-container-kit.github.io/redis-operator/guide/changelog.html)
- The official valkey-io operator makes announce type configurable. `networking.discovery.preferredEndpointType: IP` is the default. `Hostname` announces `<pod>.<headlessService>.<ns>.svc.<clusterDomain>`, needs StatefulSet, and the FQDN has no trailing dot so it works as a TLS SNI name. With TLS and IP announce, it sets a non-blocking `TLSEndpointWarning`, because clients that re-dial pod IPs fail certificate name checks. — [valkey-io/valkey-operator docs/valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)

**Failure detection, quorum, failover**
- PFAIL is local: the peer has been unreachable for more than NODE_TIMEOUT. FAIL needs a majority of primaries to report PFAIL/FAIL within `NODE_TIMEOUT * FAIL_REPORT_VALIDITY_MULT`. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- A replica wins promotion "once [it] receives ACKs from the majority of primaries". The minority side stops accepting writes after NODE_TIMEOUT, and writes sent to the minority side "have a larger window in which to get lost". — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- `cluster-replica-no-failover` accepts `no`, `yes`, and `if-empty` (Valkey 9.2+). With `if-empty`, an empty sole replica will not auto-promote. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)
- The three `CLUSTER FAILOVER` modes:
  - Default (graceful): the primary pauses clients, the replica waits until its offset matches, and the switch happens "without any window for data loss". The timeout is `cluster-manual-failover-timeout`, default 5000ms, configurable in Valkey 8.1+.
  - `FORCE`: skips the handshake with the primary but still needs a majority of primaries.
  - `TAKEOVER`: also skips cluster authorization and "violates the last-failover-wins principle". It can happen inside a minority partition and "should be used with care".
  - An `OK` reply only means the failover was scheduled. Verify it with `ROLE`, `INFO REPLICATION`, or `CLUSTER NODES`.

  — [Valkey CLUSTER FAILOVER](https://valkey.io/commands/cluster-failover/)
- Replica migration (moving spare replicas to orphaned primaries) is governed by `cluster-migration-barrier`. — [Valkey cluster spec](https://valkey.io/topics/cluster-spec/)

**Valkey 9.0 features relevant to operators**
- Valkey 9.0 (GA October 2025) added atomic slot migration, hash field expiration, and multiple databases in cluster mode. — [Linux Foundation press release](https://www.linuxfoundation.org/press/valkey-9.0-delivers-performance-and-resiliency-for-real-time-workloads); [Valkey blog: Introducing Valkey 9](https://valkey.io/blog/introducing-valkey-9/)
- Atomic slot migration commands:
  - Start: `CLUSTER MIGRATESLOTS SLOTSRANGE <start> <end> NODE <node-id>`. Repeat the SLOTSRANGE/NODE pair to queue several moves in one command.
  - Cancel: `CLUSTER CANCELSLOTMIGRATIONS` cancels all migrations originating from the node.
  - Monitor: `CLUSTER GETSLOTMIGRATIONS` reports status, duration, and outcome.
  - `CLUSTER SYNCSLOTS` is internal.

  It runs in three phases (snapshot by a child process, incremental streaming, then a brief pause and atomic ownership handoff). Rollback wipes a staging area. Clients see no `ASK` redirects, and multi-key ops need no retries. Measured 4.6x–9.5x faster than legacy migration (3→4 shards with no load: about 1m42s down to about 10.7s). — [Valkey blog: Atomic Slot Migration](https://valkey.io/blog/atomic-slot-migration/)
- Legacy key-by-key migration could stall when a client output buffer hit its limit, and unblocking it risked data loss. — [Valkey blog: Atomic Slot Migration](https://valkey.io/blog/atomic-slot-migration/) (via [InfoQ](https://www.infoq.com/news/2025/11/valkey-9-atomic-migration))
- With `shutdown-on-sigterm failover` (Valkey 9.0+), a cluster primary fails its slots over to a replica on SIGTERM. That covers node drains, evictions, and preemptions the operator did not start. The pod's `terminationGracePeriodSeconds` must exceed `cluster-manual-failover-timeout` plus headroom. — [valkey-io/valkey-operator docs/valkeycluster.md (Graceful shutdown)](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)

### Inferences
- Audit item: on scale-in, does the operator send `CLUSTER FORGET` to all remaining nodes within 60s, and only after the node holds no slots and no ValkeyNode/PVC still records its ID? The official operator's `StaleNodeForgetHeld` logic is the reference.
- Audit item: with Valkey ≥9.0, prefer `CLUSTER MIGRATESLOTS`, poll `CLUSTER GETSLOTMIGRATIONS`, and fall back to legacy `MIGRATE` only on older images. hyperspike's `internal/controller/reshard.go` already refers to CLUSTER MIGRATESLOTS and has a legacy MIGRATE path (`migrateKeysPerCall = 100`). The checks are version gating and resuming or cancelling after an operator restart.
- Audit item: a full-cluster restart with new IPs must re-converge (CLUSTER MEET using known node IDs), never re-run "cluster create" when `nodes.conf` exists. This is the single most common bug class in OT-Container-Kit.
- Operator-issued `TAKEOVER` is dangerous. Gate it behind explicit human approval when data is persistent (see section 3).

### Gaps
- I did not verify the full Valkey 8.0/8.1 changelog (for example dual-channel replication, or availability-zone hints in `CLUSTER SHARDS`). Check the valkey release notes directly.
- I did not confirm the exact Valkey version that introduced `shutdown-on-sigterm failover`. The "9.0+" figure comes from the official operator's docs, not the Valkey release notes.
- I did not read the remaining part of the cluster spec (it covers `cluster-require-full-coverage`, among other things).

## 2. Topology modes (cluster vs Sentinel vs standalone+replicas) and operator support

### Takeaway
Mature Redis operators (OT-Container-Kit, chideat) support all of cluster, replication+Sentinel, and standalone. The official Valkey operator is cluster-only today, and its ValkeyNode abstraction is designed to add standalone and replication later. Sentinel support is a large source of bugs in OT-Container-Kit.

### Cited Findings
- OT-Container-Kit redis-operator supports standalone, cluster, replication, and sentinel modes. It has 1,495 stars, latest release v0.28.0 (2026-12-07), and is still pre-1.0. — [GitHub repo](https://github.com/OT-CONTAINER-KIT/redis-operator) (GitHub API, 2026-12-10)
- Open OT Sentinel and replication issues:
  - #1883 "Unconditional SENTINEL RESET + reconcile blocked by replication-not-ready: master loss during topology blind window causes permanent failover failure and deadlock"
  - #1738 "does not update Pod label after Sentinel failover"
  - #1959 "RedisReplication cannot recover from node-wise reboot"
  - #2022 "Standalone RedisSentinel readiness reports Ready while monitoring 0.0.0.0"
  - #2023 "RedisReplication preStop hook blocks until the grace period when the first Sentinel address is unreachable"

  — [OT issue tracker](https://github.com/OT-CONTAINER-KIT/redis-operator/issues)
- spotahome/redis-operator (Sentinel-only, 1,662 stars) is **archived**. Its last push was 2024-07-01 and its last release v1.3.0-rc1 (2023-08). — [GitHub repo](https://github.com/spotahome/redis-operator) (GitHub API, 2026-12-10)
- chideat/valkey-operator handles "Valkey Cluster, Valkey Sentinel (failover) and replica instances, with ACL, TLS, online scaling and version upgrades". Latest release v2.1.1 (2026-11-17), 31 stars. — [GitHub repo](https://github.com/chideat/valkey-operator)
- SAP/valkey-operator: "Manage Valkey clusters in Kubernetes", 52 stars, active Dec 2026. — [GitHub repo](https://github.com/sap/valkey-operator)
- The official valkey-io operator currently supports only cluster mode. Standard primary-replica setups and Sentinel are planned. — [Percona blog, Apr 2026](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/). ValkeyNode is meant to be "reusable across future Valkey deployment modes (standalone, replication, etc.)". — [valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)
- In standalone mode, the official operator resolves role from `INFO replication`. In cluster mode it uses slot ownership, because "a restarting cluster replica reports `role:master`... for several seconds before replication is re-established". — [architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)
- hyperspike/valkey-operator: `Valkey` defaults to cluster mode. `spec.standalone: true` runs a single server with `cluster-enabled no`, `replicas` must be 0, and the setting is immutable. There is also a `ValkeyGlobal` CRD for multi-cluster setups (open issues #453/#454 cover a standalone global and REPLICAOF across clusters). — [hyperspike README](https://github.com/hyperspike/valkey-operator); [issues](https://github.com/hyperspike/valkey-operator/issues)

### Inferences
- hyperspike has no HA path for non-cluster clients (standalone + replicas with failover). Competitors (OT, chideat) cover it with Sentinel, and the official operator plans it. If added, operator-driven failover without Sentinel (CNPG-style, using leases) avoids a whole class of Sentinel reconciliation bugs seen in OT.
- When deciding a node's role in cluster mode, read slot ownership from the `myself` line, not `INFO role`. This is a concrete audit item.

### Gaps
- I did not inspect KubeBlocks' Redis/Valkey addon in depth. It is known to support Redis Cluster sharding (`shardingSpecs`, `shards: N`) since v0.8.2 and to use OpsRequests for scaling and volume expansion. Sources: [kbcli v0.8.2 release](https://github.com/apecloud/kbcli/releases/tag/v0.8.2), [kubeblocks #7203](https://github.com/apecloud/kubeblocks/issues/7203). I found no current documentation on online shard-count changes.
- Percona does not ship its own Valkey operator. It contributes to the official one. — [Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)

## 3. Workload management: StatefulSet vs direct pod management, PVCs, PDBs, placement, rolling updates

### Takeaway
CloudNativePG manages Pods and PVCs directly because StatefulSet cannot resize PVCs, cannot order updates by role, and cannot handle multi-PVC coherence or per-node recovery policy. The official Valkey operator takes a middle path: one single-replica StatefulSet per node (ValkeyNode CRD), keeping the kubelet/StatefulSet "at-most-one" identity guarantee while gaining per-node control. hyperspike currently uses one StatefulSet per cluster with partition stepping plus a surge StatefulSet, and its open issue #437 proposes moving to per-node resources.

### Cited Findings
**CloudNativePG (gold standard)**
- CNPG "implements its own custom controller to manage PostgreSQL instances, instead of relying on the `StatefulSet` controller". Reasons it gives:
  - PVC resizing is "a well known limitation of `StatefulSet`".
  - Some operations must run replicas first and then the primary "only after an updated replica is promoted", while others (lowering `max_connections`) must run primary first.
  - Coherence of multiple PVCs (PGDATA + WAL): a StatefulSet would recreate a deleted PVC, "leading to a corrupted PostgreSQL instance".
  - Node-maintenance choices (re-clone onto a new PVC, reschedule and remount, or wait for the node) can be set per cluster.

  — [CNPG controller.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/controller.md)
- CNPG rolling updates go "one Pod at a time, starting from the one with the highest serial. The primary is always the last node to be upgraded." `primaryUpdateStrategy` is `unsupervised` (the default) or `supervised`. `primaryUpdateMethod` is `restart` or `switchover` (to "the most aligned replica"). With `switchover`, image and config changes cannot be combined in one update. — [CNPG rolling_update.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/rolling_update.md)
- CNPG's instance manager runs as PID 1 in each pod, serves the startup, liveness, and readiness probes, and controls shutdown (CHECKPOINT, then smart shutdown, then fast; `smartShutdownTimeout`/`stopDelay` default to 0 and 1800s). Primary isolation is handled by a "primary lease" loop, and liveness fails if that loop stops renewing. `startDelay` defaults to 3600s, so a recovering replica is not killed. — [CNPG instance_manager.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/instance_manager.md)

**Official valkey-io operator**
- ValkeyNode is an internal CRD mapping 1:1 to a pod. It is deployed as a StatefulSet or Deployment with replicas=1, chosen through immutable `workloadType`. Deployment is for caches, StatefulSet for durable data. Singletons allow per-pod scheduling, such as keeping primaries off nodes that already host primaries. — [valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)
- Why it does not manage pods directly: with direct pod management, "if the operator were unavailable, the cluster would remain degraded". Delegating to StatefulSet/Deployment "decouple[s] cluster health from operator availability". A future `Direct` workloadType is not ruled out. — [valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)
- ValkeyNode updates go "one-at-a-time, replicas-before-primary within each shard", with the actual primary identified from a live snapshot, since it may differ from node-index 0 after failover. Before rolling a primary, the operator runs a graceful `CLUSTER FAILOVER` to a healthy replica (`failover.go`). — [architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)
- Opt-in failback (`failover.failback.mode: Enabled`, `quietPeriodSeconds` default 300, range 10–86400) moves the primary back to node-index 0 with a graceful failover only (never FORCE/TAKEOVER) once that node is a Ready, in-sync replica. During a roll it fails back immediately after sync. — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- RolePoller (5s, leader-only, exponential backoff up to 1 minute) exists because "a failover between two healthy pods moves nothing in Kubernetes". It only triggers reconciles. A 30s backstop requeue is kept. — [architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)
- PDB: one cluster-wide PDB with `maxUnavailable: 1` (`mode: Cluster|Disabled`). Each pod carries a readiness gate, `valkey.io/initial-sync-complete`, set only once the pod owns slots or has finished full sync, "so a node drain cannot evict a primary while its replacement replica is still copying the data". This needs `patch` on `pods/status`. — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- Persistence:
  - `persistence.size/storageClassName/reclaimPolicy (Retain|Delete)`.
  - StatefulSet only, and cannot be added or removed after creation.
  - Size can only grow, and storageClassName is immutable.
  - Live volume expansion is listed under "Future plans".

  — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- Config revisions: the pinned config is content-hashed (12-hex SHA-256) and mounted per revision. A live-settable allowlist (`maxmemory`, `maxmemory-policy`, `maxclients`) is applied with CONFIG SET without rolling, so restart-only keys roll pods one at a time. — [architecture.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/architecture.md)
- Scheduling offers node-axis and zone-axis spread, zone pinning of primaries, and topology spread constraints. — [valkeycluster.md (Scheduling section headings)](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- Known limitation: "A pod stuck Terminating on a Kubernetes node that has stopped responding is not replaced, because the StatefulSet waits for it to go". The user must delete the Node object or force-delete the pod. — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)

**hyperspike/valkey-operator (self)**
- Issue #437 (open) proposes replacing the StatefulSet with operator-owned per-node `ValkeyNode` resources owning Pod+PVC, "similar to CloudNativePG instances". Its motivation:
  - `rollout.go` steps `RollingUpdate.Partition` one ordinal at a time and fails primaries over first.
  - `surge.go` creates a second `<name>-surge` StatefulSet (OnDelete) for an extra pod.
  - Scale-in can only remove the highest ordinal.
  - Uniform pod template and volumeClaimTemplate.

  The listed risk is "At-most-one identity... otherwise there is a split-brain risk", so a fencing design is a prerequisite. — [hyperspike issue #437](https://github.com/hyperspike/valkey-operator/issues/437)
- Persistence modes `none | rdb | aof | rdb+aof` (default rdb), with `aof.fsync`. Mode changes are applied with CONFIG SET without restarting pods. — [hyperspike README](https://github.com/hyperspike/valkey-operator)

**OT-Container-Kit bugs in this area**
- #1987 "follower scale-down deletes pods without removing them from the Redis cluster" (v0.27.0, closed). #1880 "NodePort cluster scaling rolls every existing pod in the role" (open). #1407 "node cannot init/rejoin after scale-in and scale-out due to already stored configuration". #1923 "RepairStaleReplication interrupts in-progress full resync, causing infinite replication loop for large datasets". — [OT issues](https://github.com/OT-CONTAINER-KIT/redis-operator/issues)
- #2000 (open): the preStop failover hook targets `127.0.0.6` behind an Istio sidecar, so no manual failover happens. — [OT issue #2000](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/2000)

**Kubernetes platform constraint**
- Editing a StatefulSet's `volumeClaimTemplates` directly errors. The documented workaround is to delete the StatefulSet with orphan cascade, resize the PVCs, and recreate it. — [GKE volume expansion docs](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/volume-expansion); KEP-661 history: [kubernetes/enhancements#661](https://www.github.com/kubernetes/enhancements/issues/661)

### Inferences
- Audit checklist:
  - Rolls go replicas first, then a graceful failover, then the old primary.
  - The primary is identified from live state, not the ordinal.
  - A roll gates on readiness that means "data synced", not "process up". The official operator's readiness gate is a strong pattern to copy, and it also makes PDBs meaningful during node drains.
  - Live-settable config does not roll pods.
  - Grace period ≥ manual-failover-timeout + buffer.
  - preStop/SIGTERM failover is robust to service-mesh sidecars (OT #2000).
  - Replica scale-down calls CLUSTER FORGET (OT #1987).
  - PVC expansion path exists: orphan-delete and recreate the StatefulSet, or per-node PVC ownership.
- Choosing between single-replica StatefulSets per node (official) and direct pods (CNPG) for hyperspike #437: per-node StatefulSets get per-node control while keeping at-most-one identity for free. Direct pods need explicit fencing (a CNPG-style lease or operator-held fencing). The official operator documents its downside: a pod Terminating on a dead node blocks replacement.
- Remove the surge StatefulSet hack once per-node workloads exist. A surge then becomes "create one more node".

### Gaps
- I did not verify whether KEP-4650 (StatefulSet volumeClaimTemplates resize) reached alpha or beta by Kubernetes 1.35/1.36. Search returned nothing authoritative.
- The CNPG architecture page on cloudnative-pg.io failed to fetch (the site moved to `/docs/`). The GitHub source docs were used instead.
- I did not fetch CNPG's failover.md, so the details of the "safe primary election" lease are thinly sourced (only references from instance_manager.md).

## 4. Data safety: backups/restore, TLS, auth/ACL, secret rotation, persistence, quorum-loss recovery

### Takeaway
The best Valkey-specific practice in 2026 is the official operator's. It does not auto-takeover persistent data without quorum (it requires annotation-based human approval), it rotates system passwords in two phases with dual passwords, it uses dedicated internal ACL users, and it supports BYO or cert-manager TLS with optional mTLS. Backups/restore are a weak spot in every Valkey operator examined. CNPG's object-store backup/PITR remains the reference model.

### Cited Findings
**Quorum-loss recovery (official operator)**
- Without failover quorum (for example a single shard), Valkey cannot promote a replica.
  - With persistence, the operator does **not** take over automatically, because "a timer cannot distinguish a dead primary from a partitioned or slow-restarting one, and takeover may discard writes that exist only on the primary's volume". It sets `Degraded=True` with reason `AwaitingManualTakeover` and requires a `valkey.io/force-takeover=<primary-id-list>` annotation (resourceVersion-checked, consumed per attempt). It warns: "The operator does not fence the old process for you."
  - Without persistence, it promotes with `CLUSTER FAILOVER TAKEOVER` once the primary's failure is confirmed.

  — [valkeycluster.md (Persistence/Failure handling)](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- Restart-of-primary data-loss trap without persistence: when a primary restarts, it waits (up to 6× `cluster-node-timeout`, capped at 5 minutes) until its replicas have been promoted or follow another node, then clears `/data` and rejoins as a replica. With persistence but RDB only, a restarted primary reloads an older snapshot "and its replica, which may hold [newer writes], full-syncs to the older data". The docs recommend `appendonly yes`. — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- `cluster-node-timeout` is left at the Valkey default (15s). Earlier operator versions hard-coded 2000ms, which caused oversensitivity. — [valkeycluster.md (Failover tuning)](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)

**Auth/ACL and rotation**
- Internal users are `_operator`, `_replication`, and `_exporter`. Their passwords live in the `valkey-<cluster>-system-passwords` Secret. Rotation is opt-in (`acl.systemUsers.passwordRotation.intervalDays`, 1–3650, default 30):
  1. Load the new password next to the old one on all nodes.
  2. Switch clients to the new one (`CONFIG SET primaryauth` for replicas).
  3. Remove the old password after probes and replicas have switched, and no sooner than 5 minutes later.

  The exporter keeps its old password until its container restarts (`ExporterPasswordHeld`). — [valkeycluster.md (System password rotation)](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)
- User ACLs are declared in the CR (an `enabled` flag, password Secret refs with multiple keys for rotation, command categories, key patterns) and can be changed without restarts. — [Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)

**TLS**
- `networking.tls.certificates.server.secretName` (BYO or cert-manager). `clientAuth.mode: Optional|Required|Disabled`, `certificateUser: Disabled|CN|URI` maps a client certificate to an ACL user, and extra client CAs can be PEM or SPIFFE bundles. TLS covers node-to-node and replication traffic. — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md); [Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)
- hyperspike's API includes a cert-manager `IssuerRef` for signing the server certificate. — hyperspike `api/v1/valkey_types.go` (local source, line ~88)

**Backups**
- The official operator's docs list no backup/restore CRD. Percona reports "Data persistence is planned: background snapshots and AOF streaming." — [Percona blog](https://www.percona.com/blog/managing-valkey-cluster-in-kubernetes/)
- OT-Container-Kit has an open issue #1822, "Reliable reconciliation pause for backup/restore workflows". This suggests backup is handled outside the operator. — [OT issues](https://github.com/OT-CONTAINER-KIT/redis-operator/issues/1822)
- The official operator supports pausing reconciliation (a "Pausing reconciliation" doc section exists). — [valkeycluster.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeycluster.md)

### Inferences
- Audit checklist:
  - Never auto-TAKEOVER persistent shards without quorum. Surface a condition and require explicit approval.
  - Default or strongly recommend AOF for "durable" mode.
  - A crashed primary must not overwrite a newer replica.
  - Rotate system passwords in two phases with dual-password overlap.
  - Use separate ACL users for the operator, replication, and the exporter, with least privilege.
  - Expose a reconcile-pause switch for manual or backup operations.
  - TLS SANs cover hostname announce.
  - Offer client-certificate-to-ACL-user mapping.
- Backups are a differentiation opportunity: no Valkey operator surveyed has a CNPG-grade Backup/ScheduledBackup/restore-to-new-cluster CRD set. A cluster-mode backup needs per-shard RDB (BGSAVE on replicas) plus a slot map so a restore can rebuild the topology.

### Gaps
- I did not verify backup features in chideat/valkey-operator, SAP, or KubeBlocks (KubeBlocks has a generic backup framework, but this was not checked for Valkey).
- I found no source for a Valkey-native PITR equivalent.

## 5. Agent/sidecar vs central controller exec/connection patterns; comparative summary

### Takeaway
CNPG embeds an instance manager (PID 1) that owns the database process, probes, shutdown, and primary-lease fencing. The official Valkey operator instead runs a central controller holding a pooled, persistent client connection per node (no exec), plus server-side features (`shutdown-on-sigterm failover`) and init/probe scripts from ConfigMaps. hyperspike has an open "Create Sidecar manager" issue (#99) and a sidecar Dockerfile.

### Cited Findings
- CNPG: "CloudNativePG does not rely on an external tool for failover management. It simply relies on the Kubernetes API server and... the Postgres instance manager", which runs as PID 1 and backs the probes. — [CNPG instance_manager.md](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/instance_manager.md)
- Official Valkey operator:
  - `GetClusterState` fans out to each pod IP with `CLUSTER MYID`, `CLUSTER MYSHARDID`, `INFO`, `CLUSTER INFO`, and `CLUSTER NODES` in one round trip, on a client pinned to that node.
  - Unreachable nodes are recorded as `IncompleteScrape`.
  - The pool keeps one client per address across reconciles, logged in as `_operator`, with an idle PING about every second.
  - The state is "observed state only, never desired state".

  — [clusterstate-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/clusterstate-design.md)
- Official operator design principle: ValkeyNode is "deliberately 'dumb'". It reconciles infrastructure, and "all cluster-level awareness lives in the parent controller". — [valkeynode-design.md](https://github.com/valkey-io/valkey-operator/blob/main/docs/valkeynode-design.md)
- hyperspike open issues: #99 "Create Sidecar manager", #437 per-node resources, #458 "Investigate Istio integration", #230 provider test harnesses, #17 NetworkPolicies. The repo has `Dockerfile.sidecar` and a `sidecar/` directory. — [hyperspike issues](https://github.com/hyperspike/valkey-operator/issues); local repo listing

**Comparison snapshot (GitHub API, 2026-12-10)**

| Operator | Stars | Status / latest | Modes | Notes |
|---|---|---|---|---|
| valkey-io/valkey-operator (official) | 441 | Created 2025-09-26. v0.10.0 (2026-11-30). README: "not ready for production use", API `v1alpha1` | Cluster only | ValkeyNode per pod (StatefulSet/Deployment), readiness gate, guarded takeover, failback, 2-phase password rotation, mTLS, atomic slot migration on scale-in |
| hyperspike/valkey-operator | 313 | Active | Cluster, standalone, global (multi-cluster) | Single StatefulSet + partition rollout + surge STS. Persistence modes. Cert-manager. Reshard with MIGRATESLOTS/MIGRATE |
| OT-CONTAINER-KIT/redis-operator | 1,495 | v0.28.0 (2026-12-07), pre-1.0 | Standalone/cluster/replication/sentinel | Many IP-change, scale-down, and Sentinel bugs (above) |
| spotahome/redis-operator | 1,662 | **Archived**, last push 2024-07 | Sentinel | Do not use as a reference for current behavior |
| chideat/valkey-operator | 31 | v2.1.1 (2026-11-17) | Cluster, sentinel, replica | ACL, TLS, online scaling, upgrades |
| SAP/valkey-operator | 52 | Active | Valkey | Not examined in depth |
| KubeBlocks (apecloud) | n/a (addons 90) | Active | Redis cluster via sharding | Generic OpsRequest model |
| CloudNativePG | 9,725 | Active | Postgres | Gold standard: direct pod/PVC mgmt, instance manager, supervised/unsupervised primary update |

Sources: GitHub repos ([valkey-io](https://github.com/valkey-io/valkey-operator), [hyperspike](https://github.com/hyperspike/valkey-operator), [OT](https://github.com/OT-CONTAINER-KIT/redis-operator), [spotahome](https://github.com/spotahome/redis-operator), [chideat](https://github.com/chideat/valkey-operator), [SAP](https://github.com/sap/valkey-operator), [kubeblocks-addons](https://github.com/apecloud/kubeblocks-addons), [CNPG](https://github.com/cloudnative-pg/cloudnative-pg))

- The sources conflict on whether the official operator has reached 1.0. A search snippet said valkey.io mentions "a 1.0.0 release with an upgrade path from 0.x", but the GitHub releases list shows v0.10.0 (2026-11-30) as latest, and the README still says not production ready. Treat it as pre-1.0 as of 2026-12-10. — [valkey-io releases](https://github.com/valkey-io/valkey-operator/releases)
- The official operator is also distributed as a Docker Hardened Image and Helm chart (valkey.io/valkey-helm). — [Docker Hub DHI](https://hub.docker.com/hardened-images/catalog/dhi/valkey-operator-chart); [Valkey Helm blog](https://valkey.io/blog/valkey-helm-chart/)

### Inferences
- For Valkey, a central controller with persistent pooled connections (no `kubectl exec`) is now the reference pattern. It avoids the exec RBAC and the latency of shelling out to `valkey-cli`. A sidecar or instance manager pays off mainly for local fencing (CNPG lease), local `nodes.conf` repair at boot, and backup streaming. If hyperspike moves to direct pod management (#437), an in-pod agent that refuses to start or serve when it cannot confirm its identity or lease is the clean way to rebuild at-most-one identity.
- The official operator is the closest competitor, and its docs are an unusually detailed design reference. Many audit items for hyperspike can be phrased as "does hyperspike match valkey-io behavior X?" (readiness gate, guarded takeover, failback, StaleNodeForgetHeld, live config allowlist, grace period derivation, hostname announce + TLS SAN).

### Gaps
- No KubeCon or Data on Kubernetes talk content was retrieved. The official operator cites a ClickHouse singleton-StatefulSet talk ([YouTube](https://youtu.be/QLLKzOEMkUk)) as inspiration, but I did not review it.
- I did not do a deep code-level review of chideat, SAP, or KubeBlocks Valkey behavior (scale-in correctness, IP change handling).
