# Standalone with replicas

> A standalone Valkey with `replicas` needs a release newer than v0.5.5.

A [standalone server](getting-started.md#standalone-server) with `replicas`
runs one primary and that many replicas of it, with cluster mode off. The
operator fails it over: when the primary is lost it promotes a replica, and it
points the Valkey's Service at whichever server is the primary. Clients need
neither the cluster protocol nor Sentinel's, and nothing runs beside the
servers:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: cache
spec:
  standalone: true
  replicas: 2   # replicas of the one primary
```

Whether a standalone Valkey has replicas is chosen when it is created: going
from `replicas: 0` to more, or back, is refused, as it changes how the servers
start. How many replicas it has can be changed. `externalAccess` and
`workloadModel: PerNode` don't apply to it yet.

## What runs

| Object | What it is |
| --- | --- |
| StatefulSet `cache` | the servers, `cache-0` to `cache-2`: one primary and its replicas |
| Service `cache` | port 6379, to the primary |
| Service `cache-replicas` | port 6379, to the replicas, for reads |
| ConfigMap `cache-primary-state` | the server the operator last made the primary |

The operator labels the primary's pod `hyperspike.io/role=primary`, which the
`cache` Service selects, and the others `hyperspike.io/role=replica`, which
`cache-replicas` selects. A replica that is behind still serves reads, from the
data it has.

Each server announces its stable DNS name, `cache-<n>.cache-headless`, and
replicates from the primary by that name, so a pod that comes back with a new
IP keeps its place.

## Failover

**A primary that stops** (its pod is deleted or evicted, a drain, a scale
down) is handed over first. Its preStop hook waits while the operator sends
`FAILOVER TO` the replica in sync with the most data, which pauses writes until
the replica has them all, so no write is lost. The operator then makes the
other replicas follow the new primary, moves the label, and disconnects the old
primary's clients, so that they reconnect through the Service. A rollout hands
the primary over the same way before it replaces its pod.

**A primary that is lost** (its node fails, its server crashes) is replaced
when no server has been the primary for 10 seconds. The operator promotes the
replica with the most data, by replication offset, and makes the others its
replicas. It doesn't promote one while a replica still has a live link to the
primary: then only the operator lost sight of it, and the primary still serves.
When no replica has reached the primary since it started (they all started
without it, as on waking from hibernation), it waits a minute instead: the
primary may just be slow to start, and it has the writes they missed.
Writes that hadn't reached a replica when the primary was lost are lost, as
with any asynchronous replication.

**A primary whose server crashes and restarts in its pod** (OOM, a kill) would
come back within seconds with its last snapshot, and its replicas, which have
the writes since, would resync from it and lose them. So it is held back at
start, while its replicas still follow it, until the operator has promoted one
of them, and it then starts as that replica's replica (at most about 45
seconds: then it starts as the primary). With the append-only file on, it
starts at once: the file has its writes.

Only the operator fails the primary over: while the operator is down, a lost
primary stays lost. A primary that the operator and its replicas can't reach,
but some clients still can, takes writes that are lost when it comes back as a
replica of the one promoted meanwhile. For failover that doesn't depend on the
operator, use [Sentinel](sentinel.md).

`valkey_failovers_total` counts the operator's failovers, by `reason`:
`lost_primary`, `stopping_primary` or `rollout` (see [Monitoring](monitoring.md)).
The events of the Valkey say what happened: `Failover` when the operator
promotes or hands over, `PrimaryChanged` when the primary moved.

## Hibernation and backups

[Hibernation](hibernation.md) stops every server and keeps its volume. The
servers come back with the primary they had, recorded in `cache-primary-state`.

A [backup](backups.md) is taken from a replica in sync, so the primary's clients
don't pay for the snapshot, or from the primary when there is none.

## Sentinel or the operator

| | Operator failover | [Sentinel](sentinel.md) |
| --- | --- | --- |
| Runs beside the servers | nothing | 3 Sentinels and 2 HAProxy pods |
| Who fails over | the operator | the Sentinels, a quorum of them |
| Clients that speak Sentinel | no | yes, on port 26379 |
| A lost primary is replaced after | 10 seconds | `downAfterMilliseconds` and a vote |
| While the operator is down | no failover | failover as usual |
