# Hibernation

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
Delete` (except with `workloadModel: PerNode`, where scaling a node's
StatefulSet to 0 leaves its claim), or with persistence mode `none`.
A surge rollout under way finishes first, so no shard is left on a surge
pod's emptyDir.

A Valkey with [`sentinel`](sentinel.md#hibernation) stops its Sentinels
before its servers, and wakes with the primary it had. So does a
[standalone Valkey with replicas](standalone-replicas.md#hibernation-and-backups).
