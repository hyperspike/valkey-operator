# Storage and persistence

## Volumes

Each node keeps its data on a PersistentVolumeClaim, 8Gi by default. Set
`spec.storage` to change the claim. Claim templates are immutable, so
`spec.storage` only takes effect for new Valkeys; a later change is reported in
the `StorageSynced` condition and otherwise ignored.

The claims outlive the Valkey by default. To delete them along with it, or when
a scale-down removes their pods, set a retention policy. Changing it does not
restart the pods:

```yaml
spec:
  persistentVolumeClaimRetentionPolicy:
    whenDeleted: Delete   # Retain | Delete (default: Retain)
    whenScaled: Delete    # Retain | Delete (default: Retain)
```

For a cache, skip the claims and keep the data in an `emptyDir`:

```yaml
spec:
  emptyDir:
    sizeLimit: 2Gi        # optional; medium: Memory for a tmpfs
  persistence:
    mode: none
```

The data survives a container restart but not the pod being deleted or
rescheduled, which includes every rolling update. A node that comes back empty
loses its data unless a replica takes over its slots first. The volume counts
toward the pod's `ephemeral-storage` limit (its memory limit with
`medium: Memory`), so raise `spec.resources` to fit. `emptyDir` can only be set
when the Valkey is created, and it can't be combined with `storage` or a
retention policy.

## Persistence

By default each node takes RDB snapshots. Choose a mode with `spec.persistence`:

```yaml
spec:
  persistence:
    mode: rdb+aof        # none | rdb | aof | rdb+aof (default: rdb)
    rdb:
      saveRules: ["900 1", "300 10", "60 10000"]
    aof:
      fsync: everysec    # always | everysec | no
```

| Mode | On restart a node loses | Use for |
|---|---|---|
| `none` | everything | caches |
| `rdb` | writes since the last snapshot | data you can afford to lose minutes of |
| `aof` | at most about a second of writes with `everysec` | durable data |
| `rdb+aof` | as `aof`, and keeps snapshots for backups | durable data |

A primary whose server crashes (killed for memory, or a segfault) is
restarted by Kubernetes within seconds, with only what it had on disk: the
last snapshot with `rdb`, nothing with `none`. Its replicas still have the
writes since. So that they keep them, the container holds a crashed primary
back before starting the server, until one of its replicas has taken the
shard over; the node then rejoins as that replica's replica and syncs from
it. This costs the shard about the cluster-node-timeout (15 seconds) without
writes, as any failover would. It holds only a node that was a primary with
slots, when one of its replicas can win an election with newer data (it was
in sync until the primary went down, and neither
`cluster-replica-no-failover` nor `cluster-replica-validity-factor` rules it
out) and enough other primaries answer to elect it; otherwise it starts at
once. It holds for about three node timeouts at most. With `aof` and `rdb+aof`
it doesn't hold: the node restores its writes from the append-only file and
comes back within seconds. A shard without replicas has nothing newer to
wait for: use `aof` or `rdb+aof` there for data that has to survive a crash.
Rollouts, drains and deleted pods aren't held either way: the primary hands
over to a replica before it stops. When that can't finish (no replica in
sync), with `rdb` it pauses writes and saves a snapshot that holds them all,
and starts at once on that; with `none` it saves nothing, and comes back as
after a crash.

Pods from before this behaviour get it with their next rollout.

Changing the mode does not restart pods. The operator switches running nodes
with `CONFIG SET`, waits until each has written its data in the new format, and
only then updates `valkey.conf`. It turns off what the old mode wrote about two
minutes later, once a restarting pod is sure to get the new `valkey.conf`.
Restarting a node straight into a new mode would make it load nothing or stale
data. `kubectl get valkey <name> -o yaml` shows progress in the
`PersistenceApplied` condition and `status.persistenceSwitch`.

Switching to `none` takes one last snapshot: a node that restarts later loads
the data as of the switch.

When `persistence` is set, `extraConfig` cannot also set `save`, `appendonly` or
`appendfsync`. To move those settings out of `extraConfig`, set `persistence`
and remove them in the same edit. The operator first reads the mode the running
nodes use, so if the edit restarts the pods they come back in the mode their
files are in, then switches them live. It waits until it can reach every pod
before it applies the edit.

The operator records the mode on each data volume (the
`hyperspike.io/persistence` annotation). If a Valkey is deleted and recreated
over its retained volumes, it starts in the recorded mode and switches live.

## Losing a primary's volume

A primary whose volume is lost (deleted, or a node with local storage gone)
comes back empty, with a new node ID. Valkey's own election normally promotes
one of its replicas before then. When it can't (too few primaries left to
vote, say), the operator can promote the replica with the most data with
`CLUSTER FAILOVER TAKEOVER`. TAKEOVER needs no vote, so it is only safe once
the old primary is gone for good: if it is still running somewhere, the shard
splits and the writes it acknowledges afterwards are lost.

`spec.takeoverPolicy` decides who makes that call:

- `Automatic`: the operator promotes straight away. This is the default for a
  cache (`persistence.mode: none`, or `emptyDir`), whose pods lose their data
  on every restart anyway.
- `Manual`: the default otherwise. The operator promotes nothing, the shard's
  slots go unserved, and the Valkey is `Degraded` with reason
  `AwaitingManualTakeover`. The condition names each vanished primary's node
  ID, with the replica that would take over and its replication offset:

  ```sh
  kubectl get valkey <name> -o jsonpath='{.status.conditions[?(@.type=="Degraded")].message}'
  ```

  Check that the old primary is really gone, then approve by node ID
  (comma-separate several):

  ```sh
  kubectl annotate valkey <name> hyperspike.io/approve-takeover=<node-id>
  ```

  Node IDs are never reused, so a leftover approval can't approve a later
  takeover; remove the annotation whenever convenient.
