# Rollouts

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
  the shutdown save. The hook takes at most half of it, and 30 seconds.
- On Valkey 9 and later, the operator also sets `shutdown-on-sigterm
  failover` on every node, so a primary that gets SIGTERM without the hook
  having handed its slots over (the hook failed or timed out, or a service
  mesh cut the pod off before it ran) still promotes a synced replica before
  it exits. The server waits up to `shutdown-timeout` (10 seconds) for a
  replica to catch up, inside the same grace period. It is set at runtime,
  as older versions refuse to start with it, and set again after a node
  restarts. Setting `shutdown-on-sigterm` in `extraConfig` turns this off.
- A pod that can't start on the new template (its image can't be pulled, it
  crashes, or it fits on no node) stops the rollout there. Correct the spec,
  and the operator replaces that pod and goes on. It leaves the pod alone if
  that could lose data: on `emptyDir`, when the server has run and the other
  pods don't own every slot. Delete such a pod by hand if its data may go. Nor
  can it help a pod that can't start on the template it had before the rollout
  (that image is gone, say) while pods with a higher number still run on it:
  make the old template work again.

## Workload model

By default every node of a Valkey runs in one StatefulSet named after it,
and pod `<name>-<i>` is node `i`. With `spec.workloadModel: PerNode` each
node runs in a StatefulSet of its own instead:

| Object | Name |
|---|---|
| StatefulSet | `<name>-<i>`, one replica |
| Pod | `<name>-<i>-0` |
| Data claim | `valkey-data-<name>-<i>`, made by the operator |

```yaml
spec:
  workloadModel: PerNode
```

Rollouts, scaling, hibernation and surge pods work the same way in both
models, and nodes are replaced in the same order. The operator creates each
node's claim and deletes it according to
`spec.persistentVolumeClaimRetentionPolicy`. `whenScaled: Delete` deletes a
claim only when its node is removed, so such a Valkey can still hibernate. `kubectl get sts` lists one
StatefulSet per node. Anything that addresses a pod by name must use the
`-0` suffix. An existing claim of a node's name, such as one kept from an
earlier Valkey of the same name, is used and labelled as the node's, and the
retention policy then applies to it too.

The model can only be set when the Valkey is created, and not on a member of
a global Valkey. A PerNode Valkey's name can be at most 47 characters long,
as its node StatefulSets are named `<name>-<i>`. A Valkey of the default model
named like another's node StatefulSet (`cache-1` beside a PerNode `cache`)
leaves that StatefulSet alone and reports an error. Moving an existing Valkey between models is planned
([#437](https://github.com/hyperspike/valkey-operator/issues/437)).

## Operator upgrades

> Needs a release newer than v0.4.0. Upgrading *to* the first such release is
> already paced.

A new operator version may bring new default images, or another pod template.
That would roll every Valkey it manages at once, so the operator takes them
one at a time: the others keep their pods, with the `UpgradePending`
condition, until the one before is healthy on its new pods. A Valkey that
doesn't get healthy keeps its turn, so a bad upgrade stops at the first one.

Only the pod template waits. The operator goes on repairing, scaling and
failing over a Valkey that does, and a change to its spec that needs new pods
is never held back: it takes the upgrade along, and with it a turn if one is
free (so the others wait for it), or no turn if none is. A password rotation
or a change to the Valkey's Global counts as such a change. Such a change to
the Valkey whose turn it is doesn't end the turn; being healthy on it does.

[Pausing](pausing.md) a Valkey in the middle of its turn, to look at what the
upgrade broke, keeps the turn too. To let the others go on without it, take
the turn away:

```sh
kubectl annotate statefulset my-cluster hyperspike.io/upgrading-
```

A Valkey whose spec is invalid doesn't hold up the others either: the operator
does nothing with it until the spec is fixed. Fixed, it goes on with the turn it
had, besides any Valkey that took one meanwhile.

A hibernating Valkey takes no turn, and gives up the one it had: its pods start
on the new template when it wakes. Nor does one whose pods all fail to start (a default image that doesn't
exist, say): it gets the new template at once, which may be what it needs.
A Valkey with only some pods that haven't been able to start for 2 minutes,
or one that is already rolling, doesn't wait either. It takes a turn if one is
free, and otherwise goes ahead without one. A pod that has only just failed to
pull or be scheduled is no reason to: an autoscaler may be adding a node, or the
next pull may work.

Set `maxConcurrentUpgrades` in the operator's config ConfigMap (the chart's
`config.maxConcurrentUpgrades`) to upgrade more at a time, or to `0` for no
limit. The operator reads its ConfigMap when it starts, so restart it after
editing one by hand. To keep an operator upgrade from changing the images of a Valkey at
all, set its `spec.image` and `spec.exporterImage`.
