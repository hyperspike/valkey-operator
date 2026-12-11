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

Replicas don't make up for `none` and `rdb` when a primary crashes. Kubernetes
restarts its container within seconds, which is sooner than the other nodes
call it failed (15 seconds) and promote a replica. It is then still the
primary, with the data of its last snapshot, and its replicas copy that and
drop the newer writes they had. Use `aof` or `rdb+aof` for data that has to
survive a crash. Rollouts, drains and deleted pods aren't affected, as the
primary hands over to a replica first.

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
