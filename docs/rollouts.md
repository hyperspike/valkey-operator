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
  the shutdown save.
