# Sentinel and HAProxy

> `spec.sentinel` needs a release newer than v0.5.5.

Some clients speak neither the cluster protocol nor Sentinel's. Argo CD, for
one, makes either a plain client or a Sentinel client. `spec.sentinel` runs a
standalone primary with replicas, [Valkey Sentinel](https://valkey.io/topics/sentinel/)
to fail it over, and HAProxy in front of it, so a plain client always reaches
the current primary:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: cache
spec:
  standalone: true
  replicas: 2              # replicas of the one primary
  sentinel:
    replicas: 3            # Sentinels; default 3
    # quorum: 2            # default: a majority of the Sentinels
    # masterName: mymaster # the name Sentinel clients ask for; default mymaster
    # downAfterMilliseconds: 10000
    # failoverTimeout: 180000
    haproxy:
      replicas: 2          # default 2
```

`sentinel` needs `standalone: true`, and like `standalone` it can only be set
when the Valkey is created. `masterName` can't be changed after that.

## What runs

| Object | What it is |
| --- | --- |
| StatefulSet `cache` | the servers, `cache-0` to `cache-2`: one primary and its replicas |
| StatefulSet `cache-sentinel` | the Sentinels |
| Deployment `cache-haproxy` | HAProxy |
| Service `cache` | port 6379, through HAProxy to the primary |
| Service `cache-replicas` | port 6379, through HAProxy to a replica, for reads |
| Service `cache-sentinel` | port 26379, the Sentinels, for Sentinel clients |
| ConfigMap `cache-sentinel-state` | the server last known to be the primary |

A plain client connects to `cache:6379`. HAProxy sends each connection to the
server that says it is the primary (`role:master`) and that a quorum of the
Sentinels name. When the primary changes, HAProxy closes the connections to
the old one, and clients reconnect to the new one. `SUBSCRIBE`, `PUBLISH` and
every other command pass through: HAProxy forwards TCP and reads none of it.

A client that only reads can connect to `cache-replicas:6379`. HAProxy
sends it to a replica that is in sync with the primary, and to the primary
while no replica is. A replica refuses writes (`READONLY`), and it may be a
moment behind the primary.

A Sentinel client asks `cache-sentinel:26379` for the primary of `mymaster`.
For Argo CD:

```
--sentinel cache-sentinel:26379 --sentinelmaster mymaster
```

The Sentinels take the Valkey's password, as the servers do. A Sentinel
client must send it to the Sentinels as well as to the servers: for Argo CD,
set both `REDIS_PASSWORD` and `REDIS_SENTINEL_PASSWORD` to it.

## Failover

The Sentinels fail the primary over, not the operator. They find it down
after `downAfterMilliseconds`, a quorum agree, and a majority of them elect
the one that promotes the replica with the most data. Every other server is
then made a replica of it.

A server's role is kept in the Sentinels. A server that starts asks them
which server is the primary, and starts as its replica, or as the primary if
they name it. When no Sentinel answers (on the first start, or with all of
them down), it takes a server that says it is a primary. If no server does,
it takes the one recorded in `cache-sentinel-state`, and on a new Valkey
`cache-0`. The operator records the primary there whenever the Valkey is
healthy.

A primary whose server crashes comes back within seconds, before the
Sentinels find it down. If it started at once it would still be the primary,
holding only its last snapshot, and its replicas would resync from it and
lose the writes since. So it waits while the Sentinels list a replica of it,
for up to three `downAfterMilliseconds` and some time to vote. Once they have
promoted a replica, it starts as that replica's replica. A server with an
append-only file starts at once: the file has its writes.

Deleting the primary's pod, or draining its node, costs less: its preStop
hook asks the Sentinels to fail it over (`SENTINEL FAILOVER`) and waits for a
replica to take over before the server stops.

## Rollouts

The servers are replaced one at a time, as a cluster's are (see
[Rollouts](rollouts.md)): only while every replica is in sync, and the
primary last, once the Sentinels have failed it over to a replica. The
Sentinels and HAProxy are replaced by their StatefulSet and Deployment, one
pod at a time. A new password, or a change to `quorum` (or to `replicas`,
while `quorum` is left to its default), `downAfterMilliseconds` or
`failoverTimeout`, restarts the Sentinels on it. While a password rotation
is under way the Sentinels, like the servers, take the previous password
too.

## Hibernation

A hibernating Valkey with sentinel (see [Hibernation](hibernation.md)) stops
the Sentinels and HAProxy first, and the servers once the Sentinels are gone.
With a Sentinel still up, the primary's preStop hook would have it fail over
to a replica that is stopping too. Before the Sentinels stop, the primary
they name is recorded in `cache-sentinel-state`. On waking, every server
starts from it: the primary that had every write is the primary again, and
the others resync from it.

## Health

The Valkey is Ready while one server is the primary, every other server is a
replica of it and in sync, every Sentinel names it and finds it well and
knows the other Sentinels and the replicas, and an HAProxy pod is Ready.
`status.nodes` lists each server's role, and each replica's primary.

Sentinel never forgets a Sentinel or a replica it has known. After fewer
Sentinels or replicas, the operator has each Sentinel that still counts the
old ones forget them (`SENTINEL RESET`), one at a time, and raises a
`SentinelReset` event. Otherwise the majority a failover needs would still
count the Sentinels that are gone.

## What works with it

TLS, passwords and ACL users, persistence, `extraConfig`, backups (taken
from a synced replica), hibernation and the PodDisruptionBudgets all work as
they do for a cluster. Sentinels and HAProxy log in to the servers as the
`_sentinel` user, whose password is in the `<name>.auth-conf` Secret.

With `prometheus` or `serviceMonitor`, every Sentinel pod runs the metrics
exporter beside the Sentinel (the `redis_sentinel_*` metrics). The exporter
reads the Sentinel as `_exporter`, which may run only the commands it reads
with. HAProxy serves its own metrics (`haproxy_*`). Both serve on port 9121.
`serviceMonitor` adds the `cache-sentinel-metrics` and `cache-haproxy-metrics`
Services, which the Valkey's ServiceMonitor scrapes with the servers'.

The [network policy](network-policies.md) guards the Sentinels and HAProxy
too:

* the Valkey's own pods reach each other on 6379, 16379 and 26379;
* the operator reaches 6379 and 26379;
* `clients` reach HAProxy (6379, and 6380 for `cache-replicas`) and the
  Sentinels (26379);
* `metrics` reach 9121.

With TLS, HAProxy passes TLS through. Clients see the servers' certificate,
which names the `cache` Service, and the servers see the clients' own
certificates. The Sentinels serve TLS on 26379 with the same certificate,
which names `cache-sentinel` too.

Not yet:

* `externalAccess`: the clients reach `cache` inside the cluster.
* `tlsClientAuth` with mode `Required`: HAProxy's health checks present no
  certificate. `Optional` works.
* `workloadModel: PerNode`.
