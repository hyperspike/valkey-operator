# Scheduling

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

`spec.nodeSelector` and `spec.tolerations` are also available. Changing any
of the four, including removing one, rolls the pods onto the new placement,
one at a time, as described in [Rollouts](rollouts.md).

Wherever the pods land, the operator never leaves a replica on the same node as
its primary if it can avoid it. It pairs each replica with a primary on another
node, in another zone when the node's `topology.kubernetes.io/zone` label says
so. A replica found on its primary's node is moved to another shard, or swapped
with a replica of one. The move costs a full resync.

## Spreading the primaries

Failovers move primaries: a rollout hands each shard over, and Valkey promotes
a replica when a primary's node fails. Over time two or more primaries can end
up on the same Kubernetes node or zone. That node then carries most of the
writes, and losing it fails over several shards at once.

The operator spreads them out again. When a cluster has nothing else going on
(every slot owned, no rollout, resharding, persistence change or scale-down
in progress), it looks for a shard whose primary shares a node with another
primary and whose replica runs on a node with fewer. It promotes that replica
with `CLUSTER FAILOVER`, which loses no writes but pauses the shard's writes for
about a second, then looks again on the next reconcile. One shard moves at a
time. When the nodes' `topology.kubernetes.io/zone` labels are known, zones are
spread first, then nodes; while some nodes' zones are known and others' are not
(a node not labelled yet), nothing is moved. Only fully synced replicas are
promoted, and only a promotion that makes the primaries strictly more spread
out, so they settle and never swap back and forth.

The cluster keeps serving throughout, so the Valkey stays `Ready` and does not
turn `Progressing`. A promotion that has not happened within 30 seconds raises a
`FailoverTimeout` warning, and that replica is passed over for 5 minutes,
doubling with each further miss up to an hour, so the operator doesn't keep
pausing the shard's writes for a failover that does not go through. A
`CLUSTER FAILOVER` that the replica refuses outright (its primary is down, say)
raises a `FailoverFailed` warning instead, and holds the replica back the same
way; the rest of the reconcile carries on.

Each one raises a `Failover` event and counts in `valkey_failovers_total` with
reason `spread`. To leave the primaries where failovers put them:

```yaml
spec:
  primaryPlacement: Any
```

A member of a global Valkey is not rebalanced: its primaries' placement is the
home and satellite members'.
