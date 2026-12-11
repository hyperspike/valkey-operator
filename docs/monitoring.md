# Monitoring and status

## Metrics

`spec.prometheus: true` adds a metrics exporter to each pod, and
`spec.serviceMonitor: true` also creates a ServiceMonitor for it. Set the
exporter's requests and limits with `spec.exporterResources`, which takes the
same form as `spec.resources`.

## Status conditions

> `status.observedGeneration` and these four conditions need a release newer than
> v0.3.1. Up to then, use `status.ready`.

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

## Node status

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
