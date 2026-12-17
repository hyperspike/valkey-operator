# Configuration

`spec.extraConfig` is appended to the end of `valkey.conf`. Use it for any
directive the Valkey spec has no field for:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: my-valkey
spec:
  nodes: 3
  extraConfig: |
    maxmemory 2gb
    maxmemory-policy allkeys-lru
    io-threads 4
```

Single-value directives override the operator's defaults. Directives that can
be given more than once, such as `save`, are added to the defaults: start with
`save ""` to clear them first. Persistence has its own field: see
[Storage and persistence](storage.md).

The operator relies on `dir`, `port`, `cluster-enabled` and the `tls-*`
settings. Overriding them can break the cluster.

## Which changes restart the pods

Valkey reads `valkey.conf` only when it starts, so most changes to
`extraConfig` roll the pods, one at a time, as described in
[Rollouts](rollouts.md).

**Adding** one of the directives below, or giving it a **new value**, is
applied to every running node with `CONFIG SET` instead, and nothing restarts:

| | |
|---|---|
| Memory | `maxmemory`, `maxmemory-policy`, `maxmemory-samples`, `maxmemory-eviction-tenacity` |
| Clients | `maxclients`, `timeout`, `tcp-keepalive`, `client-query-buffer-limit`, `proto-max-bulk-len` |
| Diagnostics | `slowlog-log-slower-than`, `slowlog-max-len`, `latency-monitor-threshold`, `busy-reply-threshold` |
| Background work | `hz`, `active-expire-effort`, `activedefrag`, `lazyfree-lazy-eviction`, `lazyfree-lazy-expire`, `lazyfree-lazy-server-del`, `lazyfree-lazy-user-del`, `lazyfree-lazy-user-flush` |
| Encodings | `hash-max-listpack-entries`, `hash-max-listpack-value`, `list-max-listpack-size`, `set-max-intset-entries`, `set-max-listpack-entries`, `zset-max-listpack-entries`, `zset-max-listpack-value` |
| Other | `notify-keyspace-events`, `repl-backlog-size` |

The line must give the directive a single value, bare or in quotes. Removing
one of these lines still rolls the pods, which go back to the default as they
restart. To avoid the restart, set the directive to its default instead of
removing it.

`valkey.conf` gets the new value too, so a node that restarts later keeps it.
A node that restarts within a minute or two of the change may still start
with the old one, because the kubelet refreshes its copy of the ConfigMap
periodically. The operator checks the nodes again on every reconcile and sets
the value again.

The `ConfigApplied` condition reports whether every node runs these values. It
is `False` with reason `Failed`, and a `ConfigFailed` event is raised, when a
node refuses a value. Nothing else waits for it, the other values are still
applied, and the operator tries again
every 30 seconds. The condition is absent when `extraConfig` sets none of
these directives.
