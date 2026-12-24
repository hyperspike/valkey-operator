# Monitoring and status

> The operator's `valkey_` metrics, the alerts, `status.workload` and the
> `Paused` and `UpgradePending` conditions need a release newer than v0.4.0.

## Valkey metrics

`spec.prometheus: true` adds a metrics exporter to each pod, and
`spec.serviceMonitor: true` also creates a ServiceMonitor for it. Set the
exporter's requests and limits with `spec.exporterResources`, which takes the
same form as `spec.resources`.

## Operator metrics

The operator reports on every Valkey it manages, next to controller-runtime's
own metrics, on its HTTPS metrics endpoint (port 8443). Each `valkey_` series
has the `namespace` and `name` of its Valkey:

| Metric | Meaning |
|---|---|
| `valkey_cluster_ready`, `valkey_cluster_available` | 1 while the condition of that name is true; `available` has no series while the spec is invalid, since nothing was checked |
| `valkey_cluster_hibernated`, `valkey_cluster_paused` | 1 while the Valkey is [hibernating](hibernation.md) or [paused](pausing.md) |
| `valkey_cluster_upgrade_pending` | 1 while it waits for its turn in an [operator upgrade](rollouts.md#operator-upgrades) |
| `valkey_cluster_slots_assigned` | hash slots that have an owner, of 16384; a node that has yet to join isn't asked |
| `valkey_rollout_pods_remaining` | pods a rollout has yet to replace |
| `valkey_reshard_in_flight` | 1 while a slot migration runs |
| `valkey_reshard_slots_migrated_total`, `valkey_reshard_failures_total`, `valkey_reshard_duration_seconds` | slot migrations |
| `valkey_failovers_total` | failovers the operator asked for, by `reason`: `rollout`, `placement`, `vanished_primary`, `home_promotion`, `spread`, `lost_primary` or `stopping_primary` |
| `valkey_stream_group_errors_total` | failed checks of a [ValkeyStreamGroup](stream-consumer-groups.md), whose `namespace` and `name` it has |
| `valkey_last_successful_reconcile_timestamp_seconds` | when a reconcile last succeeded |

Failovers Valkey decides on by itself aren't counted: the operator doesn't
see them happen.

The chart installs a ServiceMonitor for the endpoint, and alerts on it, with

```sh
--set monitoring.enabled=true --set monitoring.labels.release=prometheus
```

where the labels are whatever your Prometheus selects monitors and rules by.
It needs the Prometheus operator's CRDs, and Prometheus may only read the
metrics once its service account is bound to the `metrics-reader` ClusterRole:

```sh
kubectl create clusterrolebinding prometheus-valkey-operator \
  --clusterrole=valkey-operator-metrics-reader --serviceaccount=monitoring:prometheus
```

With a ServiceMonitor of your own, set `honorLabels: true`. Otherwise
Prometheus replaces the `namespace` label with the operator's and keeps the
Valkey's as `exported_namespace`, which the alerts don't look at.

The alerts are in [`config/prometheus/rules.yaml`](../config/prometheus/rules.yaml):

| Alert | Fires when |
|---|---|
| `ValkeyUnavailable` (critical) | a node is unreachable, or slots have no owner, for 5 minutes |
| `ValkeyNotReady` | a Valkey hasn't reached its spec for an hour |
| `ValkeyReshardFailing` | more than 2 slot migrations failed within an hour |
| `ValkeyStreamGroupFailing` | the checks of a ValkeyStreamGroup have kept failing for 15 minutes |
| `ValkeyPaused` (info) | a Valkey has been paused for a day |
| `ValkeyOperatorDown` (critical) | no operator has reported for 15 minutes |
| `ValkeyOperatorReconcileErrors` | over 10% of reconciles fail, for 15 minutes |
| `ValkeyOperatorQueueBacklog` | more than 10 objects have waited for 15 minutes |

## Status conditions

> `status.observedGeneration` and these four conditions need v0.4.0 or later.
> Before that, use `status.ready`.

Each Valkey reports `status.observedGeneration`, the generation of the spec
the rest of the status describes, and four standard conditions:

| Condition | True when |
|---|---|
| `Ready` | the cluster serves the current spec: it is `Available` and not `Progressing` |
| `Available` | every node is reachable and the cluster owns every slot |
| `Progressing` | the operator is changing the cluster: creating, scaling, resharding, rolling the pods, switching persistence, or hibernating |
| `Degraded` | the last reconcile failed (`ReconcileError`), the spec cannot be acted on (`InvalidSpec`), or a takeover waits for approval (`AwaitingManualTakeover`, see [storage](storage.md#losing-a-primarys-volume)) |

```shell
kubectl wait valkey/my-valkey --for=condition=Ready
```

A GitOps tool should treat the Valkey as current once `observedGeneration`
equals `metadata.generation` and `Ready` is `True`. While a change is rolled
out, or slots migrate, the cluster stays `Available` but `Ready` is `False`, with the
`Progressing` reason (`RollingOut`, say). If a reconcile fails before the
operator acts on a new spec, `observedGeneration` stays on the last spec it
did act on and `Ready` is `False` with reason `ReconcileError`.
`status.ready` is deprecated: it
only reports the last health check. It stays `true` through a rollout unless
the cluster stops serving, but is
`false` while the cluster changes shape, even if it is `Available`. The feature conditions (`PersistenceApplied`,
`Hibernated`, `StorageSynced`, `PVCRetentionPolicyApplied`) are unchanged.
`ConfigApplied` reports the [settings applied without a restart](configuration.md#which-changes-restart-the-pods),
and `ConfigDrift` the [changes made to them outside the operator](configuration.md#changes-made-outside-the-operator).
`UsersApplied` reports whether every node runs the [ACL users](users.md#how-it-works).

Two more appear only while they are true: `Paused`, while the operator
[leaves the Valkey alone](pausing.md), and `UpgradePending`, while the Valkey
waits for its turn in an [operator upgrade](rollouts.md#operator-upgrades).

`status.workload` records the operator version that last applied the pod
template, and the images in it.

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
Kubernetes event still shows up, as does
[config drift](configuration.md#changes-made-outside-the-operator); set `nodeStatusRefresh` in the operator's
config ConfigMap to a Go duration to change that, or to `0` to turn it off.
A node the operator can't query is listed with `reachable: false`, and the
list is cleared as soon as the Valkey starts to hibernate. It leaves out values
that change on every read, such as replication offsets, so the status is only
rewritten when the cluster's layout changes.
