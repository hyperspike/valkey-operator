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
