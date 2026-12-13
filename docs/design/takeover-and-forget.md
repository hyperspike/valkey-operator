# Design note: when the operator sends CLUSTER FAILOVER TAKEOVER and CLUSTER FORGET

Status: audit of the code as of the Phase 0/1 refactor (audit item 0.14),
plus the manual-approval gate (rule 5).

`CLUSTER FAILOVER TAKEOVER` promotes a replica without the agreement of its
primary or of a majority of primaries. Sent while the old primary is still
alive and taking writes, it splits the shard, and whatever the old primary
acknowledged after the split is lost when it rejoins as a replica.
`CLUSTER FORGET` drops a node ID for 60 seconds on the node it is sent to; a
node that does not get it gossips the ID back once the ban expires
([cluster spec](https://valkey.io/topics/cluster-spec/)).

The question the audit asked: can either fire on its own against a
persistent cluster during a network partition? It cannot, for the reasons
below. Any change to these paths must keep these properties.

## TAKEOVER in a single-cluster Valkey (`replaceVanished`)

The operator sends TAKEOVER to a replica only when **all** of these hold, in
this order:

1. Every pod that survives the desired size is reachable and answered both
   `INFO` and `CLUSTER NODES`. A pod that is unreachable, unscheduled or
   fails either command stops the reconcile (`errClusterNotReady`) before
   anything is promoted. A partition between the operator and any desired
   pod therefore promotes nothing.
2. If a pod that is being removed (a shrink) is unreachable, the reachable
   pods own every slot between them; otherwise the reconcile stops.
3. The replica's primary is a node ID that **no current pod has** (`stale`):
   it is in some node's `CLUSTER NODES` but every pod reported a different
   `myself` ID. With persistent volumes a restarted pod keeps its ID
   (`nodes.conf` is on the data volume), so this means the pod came back
   without its `nodes.conf`: its process is gone, and so is the old primary.
   Surge pods are never in this set, because the whole cluster reconcile is
   skipped while any surge pod exists (`surgeInProgress`).
4. The live nodes do not own every slot (`replicasToPromote`): if they do,
   Valkey has already failed the shard over and nothing is sent.
5. Under `spec.takeoverPolicy: Manual` (the default unless the Valkey is a
   cache: `persistence.mode: none` or `emptyDir`), the vanished primary's
   node ID is listed in the `hyperspike.io/approve-takeover` annotation.
   Until then the Valkey is `Degraded` with reason `AwaitingManualTakeover`
   and nothing is promoted or forgotten.
6. The chosen replica is the one with the highest replication offset, and
   it is asked for its `ROLE` first, so a TAKEOVER that an earlier reconcile
   already sent is not repeated.

After sending it the reconcile stops; the stale ID is forgotten by a later
reconcile, once the new primary owns the slots.

In a global Valkey, only a member that `promotes()` (the home of placement
`Home`) does this. With placement `Spread` and on satellites, a vanished
primary that still owns slots is kept for Valkey's own election.

## TAKEOVER in a global Valkey (`reconcileHomeForeign`)

The home sends TAKEOVER to a local replica of another member's primary only
while a **promotion** is in progress, that is, after a person raised
`spec.homeEpoch` on the `ValkeyGlobal`, and only for a primary that is
failing (and, if merely suspected, whose epoch the operator cannot read).
Outside a promotion a failing foreign primary is left to Valkey's election.
A promotion moves every shard or none. This is the guarded, human-started
takeover the valkey-io operator calls `AwaitingManualTakeover`: the decision
that the old region is gone is a spec change, not something the operator
infers.

## FORGET

- `replaceVanished` forgets only stale IDs (rule 3 above), and only once every
  desired pod is reachable (rule 1). It sends the FORGET to every node that
  still knows the ID in one pass, back to back, so all of them start their
  60s ban within a few milliseconds. A FORGET that fails is logged, and the
  next reconcile (at most 5s later while the cluster is not ready) finds the
  ID again and repeats it, well within the ban.
- A vanished primary is promoted away before it is forgotten, so its slots
  are never left unowned.
- In a global Valkey the other members' nodes are never forgotten; this
  member's stale IDs are also forgotten on the other members' reachable
  nodes (`forgetOnForeign`), with a timeout per node.
- The surge rollout forgets a surge pod's ID only once it is no longer a
  primary, and not on a node that replicates from it.

## What would change this

- Taking `nodes.conf` off the data volume (rule 3 would then fire after an
  ordinary restart).
- Acting on a partial view of the pods (rule 1).
- Promoting outside a promotion in a global Valkey.
