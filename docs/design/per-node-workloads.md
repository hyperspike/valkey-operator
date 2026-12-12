# Design: per-node StatefulSets

Issue: [#437](https://github.com/hyperspike/valkey-operator/issues/437)
Status: phases 1 and 2 implemented.

## Decision

Each Valkey node gets its own StatefulSet with one replica, behind a new field,
`spec.workloadModel`. Today's single StatefulSet stays the default, and existing
Valkeys keep it until someone changes the field.

We considered managing Pods and PVCs directly, as CloudNativePG does, and
rejected it. A bare pod has no at-most-one guarantee. To get one back, the
operator would need fencing: an in-pod agent that holds a primary lease. Pods
would also stop being replaced while the operator is down. A one-replica
StatefulSet keeps both guarantees from the kubelet and the StatefulSet
controller, which means less code in the operator. The cost is a less tidy
object list: `kubectl get sts` shows one StatefulSet per node.

## What the single StatefulSet costs today

- **Updates go in ordinal order only.** Rollouts work around this with a
  partition held at the top and stepped down one pod at a time
  (`rollout.go`). Primaries are handed off first (`handOffPrimary`), but the
  operator still can't choose which pod goes next.
- **Scale-down removes only the highest ordinal**, whatever role that node has.
- **Storage can't be changed.** Volume claim templates are immutable;
  `checkStorageSpec` reports a mismatch as a condition and keeps the old
  template. A resize means an orphan delete and recreate of the whole
  StatefulSet.
- **Every pod shares one template.** Settings for one node (a different
  zone, node selector or resources for primaries) can't be expressed.

## API

```yaml
spec:
  workloadModel: StatefulSet   # default; or PerNode
```

- An enum, `StatefulSet` or `PerNode`. It can be changed in both directions;
  a change starts a migration (see below).
- Rejected together with `global` at first, by CEL. Global members announce
  `$(POD_NAME).<member domain>`, and network LoadBalancer has a Service for
  each pod name. Both need the renaming worked through first (see
  "Open questions").
- `status.workloadModel` records the model currently in use, and the
  `WorkloadMigrated` condition reports a migration's progress, in the same way
  as `PersistenceApplied`.

## Objects in the PerNode model

For a Valkey `cache` with node index `i` (0 to `nodes × (1 + replicas) − 1`):

| Object | Name | Notes |
|---|---|---|
| StatefulSet | `cache-i` | `replicas: 1` (0 when hibernating), `serviceName: cache-headless`, `updateStrategy: RollingUpdate` |
| Pod | `cache-i-0` | made by the StatefulSet controller |
| PVC | `valkey-data-cache-i` | **made by the operator**, the same name the shared StatefulSet uses; referenced as an ordinary `persistentVolumeClaim` volume, not a claim template |

- Labels stay as they are today (`app.kubernetes.io/name=valkey`,
  `instance=cache`), and the label `hyperspike.io/node=<i>` is added. Each
  StatefulSet's selector includes the node label, so no two selectors overlap.
  The Services, PDB and NetworkPolicies select by instance and need no change.
- **The operator owns the PVCs.** This choice drives the rest of the design:
  - Migration keeps the existing claims and their data under the same names.
    No PV is rebound.
  - A resize is a patch of `spec.resources.requests` on each claim, which the
    StorageClass expands. Today it can't be done at all.
  - `persistentVolumeClaimRetentionPolicy` is done by the operator. With
    `whenDeleted: Delete` the claims get an owner reference to the Valkey.
    With `whenScaled: Delete` the operator deletes a removed node's claim
    after its StatefulSet is gone.

## How each feature maps

| Feature | Shared StatefulSet (today) | PerNode |
|---|---|---|
| Template rollout | partition held at the top, stepped down; primaries handed off before their turn | the operator updates one node's StatefulSet at a time, in the order it chooses: replicas first, then each primary after `handOffPrimary`. The partition code is not used. |
| Upgrade gating (`admitTemplate`) | annotations on the StatefulSet | the same annotations, on the Valkey (see below); a node counts as done when its pod runs its StatefulSet's update revision |
| Surge rollout | a second StatefulSet `cache-surge` | surge nodes are extra per-node StatefulSets (`cache-surge-j`); planning (`planSurge`) is unchanged |
| Repair of pods that can't start (`repairRollout`) | delete pods below the partition | delete the pod of a node whose StatefulSet is on the new revision |
| Scale up | raise `replicas` | create StatefulSets `cache-N…` and their claims |
| Scale down | lower `replicas` after moving slots off the top ordinals | the same, top indices first in v1 (any node can be removed later) |
| Hibernation | `replicas: 0` | `replicas: 0` on every node's StatefulSet; the claims stay |
| Persistence switch | per pod, through `CONFIG SET`; claims found by label | unchanged |
| Restore init container | in the template | in every template |
| Storage resize | not possible (condition only) | patch each claim; a class change replaces one node at a time, the new node syncing from its shard (later) |
| Operator down | kubelet and StatefulSet controller recreate pods | the same, per StatefulSet |
| Pod stuck Terminating on a dead node | blocks that ordinal | blocks that node only, as today |
| `takeover-and-forget.md` rules | "stale" = a node ID no current pod reports | unchanged: node IDs live in `nodes.conf` on the claim |

**Upgrade annotations go on the Valkey.** `admitTemplate` keeps its state
in annotations (`hyperspike.io/operator`, `pending-upgrade`, `upgrading`,
`applied-generation`), today on the one StatefulSet. With a StatefulSet per
node there is no single object for them, so in the PerNode model they move
to the Valkey's own metadata: one place per Valkey, as the count of places
is. `upgrading()` then lists the Valkeys, not the StatefulSets. Annotations
bump no generation, so writing them is not taken for a user's edit. The
shared model keeps them on its StatefulSet.

Code that reads "the StatefulSet" (`statefulset.go`, `rollout.go`,
`repair.go`, `upgrade.go`, `hibernation.go`, `status.go`, `surge.go`) goes
behind a small interface: list nodes, the template revision of each node,
replace node i, set the size, hibernate. The shared model implements it with
the code we have today; PerNode is the second implementation. That keeps the
default path unchanged while PerNode is built.

## Migration

Pod names change from `cache-i` to `cache-i-0`. A StatefulSet adopts only pods
named after itself, so existing pods can't be adopted, and each node restarts
once. The migration is a rollout, with a rollout's gates, run in both
directions.

**StatefulSet → PerNode.** For the highest ordinal `i` down to 0:

1. If node `i` is a primary with slots, hand it off with `handOffPrimary`.
2. Set the shared StatefulSet's retention policy to `Retain`. Then lower
   `replicas` to `i`, which stops pod `cache-i` and keeps its claim.
3. Create StatefulSet `cache-i` with the claim `valkey-data-cache-i`. The new
   pod keeps the node ID and data from that claim and rejoins the cluster as
   the same node.
4. Wait until the node is Ready and in sync (the same readiness the rollout
   waits for), then go to the next ordinal.

When `replicas` reaches 0, delete the shared StatefulSet and restore the
retention policy on the claims (owner references).

**PerNode → StatefulSet.** For `i` from 0 upwards: hand off node `i` if it is
a primary, delete StatefulSet `cache-i`, then raise the shared StatefulSet's
`replicas` to `i + 1`. Pod `cache-i` mounts the same claim through the claim
template, because it has the same name. The claim template must match the
claims, which a resize made under PerNode may have changed. The shared
template is written with the claims' current size, and a class change blocks
going back.

**Restarts and interruptions.** Progress is the set of objects in the API
server: which per-node StatefulSets exist, and the shared StatefulSet's
`replicas`. An operator that restarts mid-way carries on, and nothing in
status is needed to resume. The other cluster phases (topology, repair,
TAKEOVER) are held while a migration runs, as they are for a surge.

**What clients see.** Each node is restarted once, with a handoff for
primaries, which is the cost of a rollout. Announced hostnames change from
`cache-i.cache-headless…` to `cache-i-0.cache-headless…`, and the cluster
gossips the new names. Cluster clients follow `CLUSTER SLOTS`/`SHARDS`.
Anything that hard-codes a pod's DNS name has to be updated; the release
notes and `docs/` must say so.

## Testing

- Unit: the naming, the selectors, the claim building and the planning of each
  migration step from the object state (including resuming at each step).
- envtest: the objects created, and an operator upgrade that restarts no pod
  of a Valkey left on `StatefulSet`.
- e2e (label `pr`): create a PerNode cluster, write keys, then roll it out,
  scale it, hibernate it and resize a claim. Check that no keys are lost.
- e2e (label `upgrade`): an existing cluster under a writer, migrated to
  PerNode and back, losing nothing beyond what a rollout may lose.
- Chaos: rerun the existing failures on a PerNode cluster.

## Phases

1. Add the interface over today's StatefulSet code, with no change in
   behaviour. The `workload` interface (`internal/controller/workload.go`)
   is in: rollout, repair, surge, hibernation, scale-down, restore and the
   persistence check read the nodes through `load` and release them through
   `release`. Still on the StatefulSet directly, for phase 2: building and
   applying it (`statefulset.go`), the upgrade annotations and place
   counting (`upgrade.go`), the surge StatefulSet itself, and node indexes
   taken from pod names (`cluster.PodIndex`, which reads `cache-3-0` as 0).
2. PerNode for new Valkeys: creation, rollout, scaling, hibernation and
   surge. The field is immutable at first. Done (`internal/controller/pernode.go`),
   with these differences from the plan above:
   - Nodes are held and released from the top, as in the shared model, so
     the held nodes are always 0 to partition-1 and `rolloutBlocked`,
     `repairRollout` and the surge planner read both models alike. Choosing
     the order (replicas first) is left for later; nothing else assumes it.
   - Surge pods stay in one `<name>-surge` StatefulSet made from the node
     template, without the node label, rather than one per surge node. They
     are temporary and on emptyDir, so nothing is gained by splitting them.
   - Claims are created but never changed: a `spec.storage` change is
     reported in `StorageSynced`, as for the shared StatefulSet, until the
     resize of phase 4.
   - `status.workloadModel` comes with the migration (phase 3); until then
     the spec can't change, so it would only repeat it.
   - Node indexes come from the `hyperspike.io/node` label
     (`cluster.Pod.Index`), not from the pod name.
   - A PerNode Valkey `cache` and a StatefulSet-model Valkey `cache-1` in
     the same namespace would both want StatefulSet `cache-1`. The second
     to be created fails to apply it (it is owned by the other Valkey);
     nothing is overwritten.
3. Migration in both directions; the field becomes mutable.
4. Claim resize and per-node scheduling (primaries on separate hosts and
   zones).
5. Global members.

## Open questions

- **Global members.** Pod names are part of the clusterset hostname and of
  the per-pod LoadBalancer Services, so migration renames them across regions.
  This probably needs a member-by-member migration, coordinated through
  `ValkeyGlobal`.
- **Should PerNode become the default for new Valkeys** once phase 3 has
  shipped for a release?
- **Template overrides per node or role** (for example, primaries get
  more memory) are possible in this model. They are left out of the API until
  someone asks for them.
