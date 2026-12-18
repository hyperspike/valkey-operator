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

## Changes made outside the operator

A `CONFIG SET` made by hand, or by another tool, to one of these directives
is drift. The operator checks every node for it on each reconcile. A healthy
cluster is reconciled again every 5 minutes, so drift is found then at the
latest; set `nodeStatusRefresh` in the operator's config ConfigMap to a Go
duration to change that, or to `0` to check only when something else
reconciles the Valkey (see [Monitoring](monitoring.md#node-status)):

- **A directive `extraConfig` sets** is set back to the value `extraConfig`
  gives it, and a `ConfigDrift` warning event names the pods and the value
  they had.
- **A directive `extraConfig` doesn't set** is only reported, never changed.
  The value it should have is the one the node started with: the one the
  operator's `valkey.conf` gives it, or Valkey's built-in default for the
  node's version. A `CONFIG SET maxmemory-policy allkeys-lru` on one node
  raises a `ConfigDrift` event like this:

  ```
  vk-0: maxmemory-policy is "allkeys-lru", not "noeviction" (not in extraConfig, so the start value; left as it is)
  ```

  The value is lost when the pod is replaced. Add the directive to
  `extraConfig` to keep it, or `CONFIG SET` it back to clear the drift.

Drift raises one event per pod when it is found, related to the pod, and a
`ConfigDriftResolved` event when it is gone. Kubernetes folds events of the
same kind about the same pod into one for a few minutes, keeping the first
message, so drift that follows soon after on the same pod may only show as
a higher count. Since events expire, the status keeps it too:

```yaml
status:
  configDrift:
  - pod: vk-0
    directive: maxmemory-policy
    expected: noeviction
    live: allkeys-lru
  conditions:
  - type: ConfigDrift
    status: "True"
    reason: Drifted
    message: maxmemory-policy "allkeys-lru" on vk-0, expected "noeviction"
```

`status.configDrift` lists the drift that is still there: directives
`extraConfig` doesn't set, and ones it sets that a node refused to have set
back (`declared: true`). The `ConfigDrift` condition is `True` with reason
`Drifted` while the list isn't empty. Once the operator sets a value back it
is `False` with reason `Restored` and says what was set back, until the next
drift; otherwise it is `False` with reason `NoDrift`.

`status.liveConfig` holds the values the operator last set, and when every
node first ran them. A node that restarts within a few minutes of a change,
and so may have read the old `valkey.conf`, is given the new value without
being reported.
