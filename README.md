# valkey-operator

Provision [valkey](https://valkey.io) (redis) clusters

Read the documentation at [docs.hyperspike.io/valkey-operator](https://docs.hyperspike.io/valkey-operator/).

## Description

This operator creates valkey clusters and makes them available to other services on the k8s cluster

See the following link for more information on available Custom Resource Options: [https://doc.crds.dev/github.com/hyperspike/valkey-operator](https://doc.crds.dev/github.com/hyperspike/valkey-operator)

## Getting Started

### Prerequisites

- go version v1.22.0+
- docker version 17.03+.
- kubectl version v1.11.3+.
- Access to a Kubernetes v1.11.3+ cluster.

### Quick Start

Deploy kubernetes locally using minikube, and install the controller:

```sh
make quickstart
```

and optionally, turn on TLS and Prometheus:

```sh
make quickstart TLS=1 PROMETHEUS=1
```

### To Uninstall

```sh
make minikube-delete
```

### Standalone

A `Valkey` is a Valkey Cluster by default. Set `spec.standalone` to run a single
server with cluster mode off (`cluster-enabled no`), for clients that don't
speak the cluster protocol:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: valkey
spec:
  standalone: true
```

The operator runs one pod and skips the cluster bootstrap; `nodes` is ignored
and `replicas` must be 0. `standalone` can't be changed after creation.

### Persistence

By default each node takes RDB snapshots. Choose a mode with `spec.persistence`:

```yaml
spec:
  persistence:
    mode: rdb+aof        # none | rdb | aof | rdb+aof (default: rdb)
    rdb:
      saveRules: ["900 1", "300 10", "60 10000"]
    aof:
      fsync: everysec    # always | everysec | no
```

| Mode | On restart a node loses | Use for |
|---|---|---|
| `none` | everything | caches |
| `rdb` | writes since the last snapshot | data you can afford to lose minutes of |
| `aof` | at most about a second of writes with `everysec` | durable data |
| `rdb+aof` | as `aof`, and keeps snapshots for backups | durable data |

Changing the mode does not restart pods. The operator switches running nodes
with `CONFIG SET`, waits until each has written its data in the new format, and
only then updates `valkey.conf`. It turns off what the old mode wrote about two
minutes later, once a restarting pod is sure to get the new `valkey.conf`.
Restarting a node straight into a new mode would make it load nothing or stale
data. `kubectl get valkey <name> -o yaml` shows progress in the
`PersistenceApplied` condition and `status.persistenceSwitch`.

Switching to `none` takes one last snapshot: a node that restarts later loads
the data as of the switch.

When `persistence` is set, `extraConfig` cannot also set `save`, `appendonly` or
`appendfsync`. To move those settings out of `extraConfig`, set `persistence`
and remove them in the same edit. The operator first reads the mode the running
nodes use, so if the edit restarts the pods they come back in the mode their
files are in, then switches them live. It waits until it can reach every pod
before it applies the edit.

The operator records the mode on each data volume (the
`hyperspike.io/persistence` annotation). If a Valkey is deleted and recreated
over its retained volumes, it starts in the recorded mode and switches live.

### Storage

Each node keeps its data on a PersistentVolumeClaim, 8Gi by default. Set
`spec.storage` to change the claim. Claim templates are immutable, so
`spec.storage` only takes effect for new Valkeys; a later change is reported in
the `StorageSynced` condition and otherwise ignored.

The claims outlive the Valkey by default. To delete them along with it, or when
a scale-down removes their pods, set a retention policy. Changing it does not
restart the pods:

```yaml
spec:
  persistentVolumeClaimRetentionPolicy:
    whenDeleted: Delete   # Retain | Delete (default: Retain)
    whenScaled: Delete    # Retain | Delete (default: Retain)
```

For a cache, skip the claims and keep the data in an `emptyDir`:

```yaml
spec:
  emptyDir:
    sizeLimit: 2Gi        # optional; medium: Memory for a tmpfs
  persistence:
    mode: none
```

The data survives a container restart but not the pod being deleted or
rescheduled, which includes every rolling update. A node that comes back empty
loses its data unless a replica takes over its slots first. The volume counts
toward the pod's `ephemeral-storage` limit (its memory limit with
`medium: Memory`), so raise `spec.resources` to fit. `emptyDir` can only be set
when the Valkey is created, and it can't be combined with `storage` or a
retention policy.

### Rollouts

Changing the pod template (image, resources, config, scheduling, or an
operator upgrade) rolls the pods one at a time, and only while the cluster is
healthy and every replica is in sync:

- A primary is never deleted. Before its pod is replaced the operator fails
  its shard over gracefully (`CLUSTER FAILOVER`) to a synced replica, so a
  shard pauses for well under a second instead of failing writes until
  `cluster-node-timeout` promotes a replica.
- A cluster without replicas gets temporary ones: a `<name>-surge`
  StatefulSet on the new pod template, with emptyDir storage, starts one pod
  per primary. Each shard fails over to its surge pod, the pods are rolled,
  the shards fail back, and the surge pods are removed. This doubles the pods
  (and their resource requests) while the rollout runs. Set
  `spec.rollout.surge: false` to roll the pods one at a time instead, with
  each shard down while its pod restarts. Clusters with external access
  can't use surge pods, since their clients couldn't reach them.
- A cluster with replicas fails over to them directly, so each shard is one
  copy short while one of its pods is rolled. Set `spec.rollout.surge: true`
  to keep every copy: one temporary surge replica per shard is started and
  synced first, and removed once every pod is rolled and resynced.
- A pod is only Ready once it holds its share of the data: a primary that
  owns slots, or a replica whose sync has finished. A pod that comes back
  empty (on `emptyDir`, say) stays NotReady until it is a full copy again, so
  a drain paced by the PodDisruptionBudget waits for it too. A replica that
  can't sync stays NotReady; it isn't restarted.
- A preStop hook hands a primary's slots to a replica when its pod is
  deleted or evicted outside a rollout (a node drain, say).
  `spec.terminationGracePeriodSeconds` (default 60) bounds the handoff and
  the shutdown save.

### Hibernation

Annotate a Valkey to stop all of its pods while keeping its volumes, Secrets
and Services, so an idle cluster costs only its storage:

```sh
kubectl annotate valkey my-cluster hyperspike.io/hibernation=on
```

Each node saves its dataset as it stops. Remove the annotation to start the
pods again on the same volumes; the cluster re-forms with its data:

```sh
kubectl annotate valkey my-cluster hyperspike.io/hibernation-
```

The `Hibernated` condition reports progress, and `status.ready` is false while
hibernating. Hibernation is refused (the cluster keeps running, with a
`HibernationRefused` event) when stopping the pods would lose the data: with
`emptyDir` storage, with `persistentVolumeClaimRetentionPolicy.whenScaled:
Delete`, or with persistence mode `none`.
A surge rollout under way finishes first, so no shard is left on a surge
pod's emptyDir.

### Stream consumer groups

Valkey never deletes stream consumers. Clients usually name theirs after the
pod, so every rollout leaves dead consumers behind, often still holding
pending entries nobody will acknowledge. A `ValkeyStreamGroup` (short name
`vsg`) cleans them up:

```yaml
apiVersion: hyperspike.io/v1
kind: ValkeyStreamGroup
metadata:
  name: orders-workers
spec:
  valkeyRef:
    name: my-cluster
  stream: orders
  group: workers
  create: true          # XGROUP CREATE ... MKSTREAM if the group is missing
  reap:
    idleAfter: 10m      # stale after 10m without a command (0s turns this off)
    podSelector:        # optional: also stale once no such pod exists
      matchLabels:
        app: worker
    pending: claim      # claim (default) or drop
    claimTo: reaper     # the consumer that receives the pending entries
  interval: 1m
```

Every `interval` the operator lists the group's consumers. A consumer is stale
when its `idle` time (the time since its last command, successful or not) is
over `idleAfter`, or, with `podSelector`, when its name matches no selected
pod's name, hostname or IP. It is never judged on `inactive`, which only moves
on successful reads, so a worker that keeps polling a quiet stream is kept.

`idle` counts from when the consumer's last command was issued, so it keeps
growing while a client sits blocked in `XREADGROUP` or works on an entry.
Make `idleAfter` longer than your clients' `BLOCK` timeout and the longest
they spend on one entry, and don't use `BLOCK 0`: a worker blocked or busy
for longer than `idleAfter` is reaped, and its in-progress entries are moved
to `claimTo`. With `podSelector`, a consumer is only reaped for matching no
pod once it has been idle for 30s, and pods are read from the API server
rather than the operator's cache, so a just-started worker isn't mistaken
for a gone one.

With `pending: claim`, a stale consumer's pending entries are moved to
`claimTo` with `XCLAIM` before `XGROUP DELCONSUMER` deletes it, so no entry
loses its tracking; a worker can take them over with `XAUTOCLAIM`. The
`claimTo` consumer itself is never reaped. With `pending: drop` the entries
are deleted with the consumer. `status` reports the consumers and pending
entries left, and running totals of consumers reaped and entries reclaimed or
dropped; the same totals are exported as `valkey_stream_consumers_reaped_total`,
`valkey_stream_pending_reclaimed_total` and `valkey_stream_pending_dropped_total`.

The stream, group and `valkeyRef` can't be changed, and deleting a
`ValkeyStreamGroup` leaves the group in Valkey as it is.

### Scheduling

By default the pods prefer to run on different nodes. `spec.affinity` replaces
that default, and `spec.topologySpreadConstraints` spreads the pods over
topology domains such as zones. A constraint without a `labelSelector` selects
the cluster's own pods:

```yaml
spec:
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: topology.kubernetes.io/zone
      whenUnsatisfiable: ScheduleAnyway
```

Changing either one rolls the pods. `spec.nodeSelector` and `spec.tolerations`
are also available.

Wherever the pods land, the operator never leaves a replica on the same node as
its primary if it can avoid it. It pairs each replica with a primary on another
node, in another zone when the node's `topology.kubernetes.io/zone` label says
so. A replica found on its primary's node is moved to another shard, or swapped
with a replica of one. The move costs a full resync.

### TLS

Set `spec.tls: true` and point `spec.issuerRef` at a cert-manager issuer, in
the same form as a cert-manager `Certificate`:

```yaml
spec:
  tls: true
  issuerRef:
    name: ca-issuer
    kind: ClusterIssuer     # default: Issuer
    # group: cert-manager.io (set it for an external issuer)
```

Renewed certificates are loaded without restarting anything: Valkey checks its
certificate files every minute (`tls-auto-reload-interval`), and the external
access proxy watches its certificate directories. TLS therefore needs Valkey
9.1 or later when you set `spec.image`; older versions refuse to start with
that directive.

`spec.externalAccess.issuerRef` sets a different issuer for the external access
certificate; without it the server's issuer is used. `issuerRef` replaces the
deprecated `certIssuer` and `certIssuerType`, which still work. Set one or the
other, not both. Unlike `certIssuerType`, which defaults to `ClusterIssuer`,
`issuerRef.kind` defaults to `Issuer`, as in cert-manager. When migrating
`certIssuer: my-issuer` without a `certIssuerType`, write:

```yaml
issuerRef:
  name: my-issuer
  kind: ClusterIssuer
```

The operator emits an `IssuerKind` warning event when an `issuerRef` without a
kind names a ClusterIssuer but no Issuer exists in the namespace.

### Metrics

`spec.prometheus: true` adds a metrics exporter to each pod, and
`spec.serviceMonitor: true` also creates a ServiceMonitor for it. Set the
exporter's requests and limits with `spec.exporterResources`, which takes the
same form as `spec.resources`.

### Network policies

`spec.networkPolicy` has the operator write an ingress policy for the Valkey
pods, named after the Valkey:

```yaml
spec:
  networkPolicy:
    enabled: true
    type: Kubernetes        # or Calico, Cilium
    clients:                # who may connect on 6379; default: the Valkey's namespace
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: web
      podSelector:
        matchLabels:
          app: frontend
    metrics:                # who may scrape 9121; default: every pod in the cluster
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
```

The policy always lets in:

* the Valkey's own pods (nodes, surge pods and the external access proxy) on
  6379 and the cluster bus port 16379;
* the operator's namespace on 6379, so it can bootstrap and check the cluster;
* `clients` on 6379, by default every pod in the Valkey's namespace;
* `metrics` on the exporter port 9121, when `prometheus` or `serviceMonitor`
  is set, by default every pod in the cluster.

`clients` and `metrics` take Kubernetes `NetworkPolicyPeer`s
(`podSelector`, `namespaceSelector`, `ipBlock`); for Calico and Cilium they
are translated into those projects' selectors. An `ipBlock` may not match
the same traffic everywhere: Cilium matches CIDRs only against traffic from
outside the cluster, never pods, and Calico matches pod IPs too. Use pod and
namespace selectors for in-cluster clients. With `externalAccess` of type
`LoadBalancer`, or for a member of a global Valkey, 6379 and 16379 are open to
any source, since the traffic comes through LoadBalancers or from other
clusters. With `type: Cilium` a ClusterMesh member instead lets in the
Valkey's pods and the operator of every cluster in the mesh, by label. Egress
is not restricted.

| type | object | needs |
|------|--------|-------|
| `Kubernetes` | `networking.k8s.io/v1` `NetworkPolicy` | any CNI that enforces policies |
| `Calico` | `projectcalico.org/v3` `NetworkPolicy` | the Calico API server |
| `Cilium` | `cilium.io/v2` `CiliumNetworkPolicy` | Cilium |

If the cluster doesn't serve the chosen type's API, the operator emits a
`NetworkPolicyUnsupported` warning event and keeps whatever policy it applied
before. Changing the type replaces the policy; turning it off deletes it.
The operator watches the policies it writes and puts back any that are
edited or deleted. Calico and Cilium policies are only watched if their API
was served when the operator started; otherwise a hand edit is undone at the
next reconcile.

### Status conditions

Each Valkey reports `status.observedGeneration`, the generation of the spec
the rest of the status describes, and four standard conditions:

| Condition | True when |
|---|---|
| `Ready` | the cluster serves the current spec: it is `Available` and not `Progressing` |
| `Available` | every node is reachable and the cluster owns every slot |
| `Progressing` | the operator is changing the cluster: creating, scaling, resharding, rolling the pods, switching persistence, or hibernating |
| `Degraded` | the last reconcile failed (`ReconcileError`), or the spec cannot be acted on (`InvalidSpec`) |

```shell
kubectl wait valkey/my-valkey --for=condition=Ready
```

A GitOps tool should treat the Valkey as current once `observedGeneration`
equals `metadata.generation` and `Ready` is `True`. While a change is rolled
out the cluster stays `Available` but `Ready` is `False`, with the
`Progressing` reason (`RollingOut`, say). If a reconcile fails before the
operator acts on a new spec, `observedGeneration` stays on the last spec it
did act on and `Ready` is `False` with reason `ReconcileError`.
`status.ready` is deprecated: it
only reports the last health check, as `Available` does, and stays `true`
through a rollout. The feature conditions (`PersistenceApplied`,
`Hibernated`, `StorageSynced`, `PVCRetentionPolicyApplied`) are unchanged.

### Node status

`status.nodes` lists what each Valkey server last reported about itself: its
cluster node ID, whether it is a primary or a replica, the slots a primary
owns, a replica's primary and whether it is synced, and the Kubernetes node and
zone it runs on.

```shell
kubectl get valkey my-valkey -o jsonpath='{range .status.nodes[*]}{.name}{"\t"}{.role}{"\t"}{.slots}{.primary}{"\n"}{end}'
```

It is refreshed on each health check of a healthy cluster, and at most every
30 seconds while the cluster isn't ready or a surge rollout runs. A healthy
cluster is also checked again every 5 minutes, so a failover that raises no
Kubernetes event still shows up; set `nodeStatusRefresh` in the operator's
config ConfigMap to a Go duration to change that, or to `0` to turn it off.
A node the operator can't query is listed with `reachable: false`, and the
list is cleared as soon as the Valkey starts to hibernate. It leaves out values
that change on every read, such as replication offsets, so the status is only
rewritten when the cluster's layout changes.

## Project Distribution

### CRDs

The operator installs and upgrades its CustomResourceDefinitions itself at
startup, with server-side apply, so the schema always matches the running
version. That includes Helm installs, where Helm would otherwise never
upgrade a chart's CRDs. The manifests and the chart still ship the CRDs for
the first install. When the operator is rolled back, it leaves a CRD that a
newer version applied untouched. Pass `--install-crds=false` when something
else manages the CRDs (OLM, say); the operator then needs no RBAC on
`customresourcedefinitions` beyond what you grant it.

### Vanilla Kubernetes Manifests

To install the valkey-operator, all you need to do is run the following command:

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)
curl -sL https://github.com/hyperspike/valkey-operator/releases/download/$LATEST/install.yaml | kubectl create -f -
```

### Helm

The chart is published as an OCI artifact:

```sh
helm install valkey-operator --namespace valkey-operator-system --create-namespace oci://ghcr.io/hyperspike/charts/valkey-operator
```

and in a classic Helm repository, for tools that don't support OCI:

```sh
helm repo add valkey-operator https://hyperspike.github.io/valkey-operator
helm repo update
helm install valkey-operator valkey-operator/valkey-operator --namespace valkey-operator-system --create-namespace
```

A chart's version is the release tag without its `v`: release `v0.4.0` is
chart `0.4.0`. Releases up to v0.3.0 published the chart as
`oci://ghcr.io/hyperspike/valkey-operator` with versions like `v0.3.0-chart`;
those stay where they are, and need `--version v0.3.0-chart`.

Charts are signed: pass `--verify --keyring <keyring>` to check one against
[`KEYS`](KEYS). Images, the chart, the OLM bundle and the release files are
also signed with cosign or carry GitHub build attestations; see
[docs/signing.md](docs/signing.md).

### OLM

Each release publishes an [OLM](https://olm.operatorframework.io) bundle
image, `ghcr.io/hyperspike/valkey-operator-bundle:<tag>`, and attaches the
bundle manifests to the release as `valkey-operator-<tag>-bundle.tgz`. To
install a bundle into a cluster that runs OLM:

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)
operator-sdk run bundle ghcr.io/hyperspike/valkey-operator-bundle:$LATEST --namespace valkey-operator-system
```

The bundle installs the operator for all namespaces and runs it with
`--install-crds=false`, since OLM manages the CRDs. `make bundle` generates
and validates a bundle locally, in `bundle/`.

### Verifying the container image

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)
cosign verify ghcr.io/hyperspike/valkey-operator:$LATEST  --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity https://github.com/hyperspike/valkey-operator/.github/workflows/image.yaml@refs/tags/$LATEST
```

## Contributing

**NOTE:** Run `make help` for more information on all potential `make` targets

More information can be found via the [Kubebuilder Documentation](https://book.kubebuilder.io/introduction.html)

To step through the operator with delve in a local cluster, see
[docs/debugging.md](docs/debugging.md).

Spool up a local cluster:

```sh
make minikube
```

Proxy to the registry on the local cluster:

```sh
make registry-proxy
```

And deploy the operator:

```sh
export REGISTRY=localhost:5000; export VERSION=1; \
    make docker-build; make docker-push; \
    make build-installer; kubectl apply -f dist/install.yaml
```

## License

Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
