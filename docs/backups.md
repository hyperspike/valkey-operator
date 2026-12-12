# Backups and restores

A `ValkeyBackup` copies each shard's data to an S3-compatible object store:
AWS S3, MinIO, RustFS, Ceph, or anything else that speaks the S3 API. A new
`Valkey` can then be restored from it.

## Taking a backup

```yaml
apiVersion: hyperspike.io/v1
kind: ValkeyBackup
metadata:
  name: before-upgrade
spec:
  valkeyName: my-valkey
  destination:
    s3:
      bucket: valkey-backups
      endpoint: s3.eu-west-1.amazonaws.com   # default: s3.amazonaws.com
      region: eu-west-1
      prefix: prod                           # optional
      credentialsSecret:
        name: s3-credentials
```

The Secret holds `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and
optionally `AWS_SESSION_TOKEN`. Without `credentialsSecret` the backup uses
the credentials its pod's environment provides. Use `serviceAccountName` to
run it as a service account with an IAM role (IRSA, EKS Pod Identity).
`insecure: true` talks to the store over plain HTTP. The bucket must exist.

The operator waits until the Valkey is ready. It then runs a Job that, for
each shard, reads a snapshot from a fully synced replica, or from the primary
if the shard has none, and streams it to the bucket. The snapshot is read
over the replication protocol (`REPLCONF rdb-only`, then `SYNC`), as the
`_replication` user, whose password the clients don't have
([Authentication](authentication.md)). The node forks and writes the
snapshot as it would for a new replica: to a temporary file on its data
volume, unless `extraConfig` turns on `repl-diskless-sync`. The shard keeps
serving meanwhile. The backup speaks TLS and presents the
pods' certificate when the Valkey asks for client certificates. Its pod
carries the Valkey's labels, so the Valkey's
[network policy](network-policies.md) lets it in.

The files land under `<prefix>/<namespace>/<backup name>/`:

- `shard-<n>.rdb`: one RDB file per shard, in slot order;
- `manifest.json`: the Valkey, and the slots each shard owned.

The backup's `Succeeded` condition, and the `State` column of
`kubectl get valkeybackups`, follow it: `Pending` while it waits for the
Valkey, `Running`, then `Completed` or `Failed`, with the reason in the
condition's message. `status.shards` lists each shard's slots, the pod it
was read from, its object key and its size.

```
$ kubectl get vkb
NAME             VALKEY      STATE       AGE
before-upgrade   my-valkey   Completed   2m
```

A backup can't be changed after it is created: create another. Deleting a
`ValkeyBackup` deletes its Job, not its files: the bucket's lifecycle rules
expire those.

Each shard's snapshot is consistent on its own. The shards are read one
after another, not at the same instant, so a write that touches two shards
may be in the snapshot of one and not the other.

Members of a [global Valkey](design/multi-cluster.md) can't be backed up yet.

## On a schedule

```yaml
apiVersion: hyperspike.io/v1
kind: ValkeyScheduledBackup
metadata:
  name: nightly
spec:
  schedule: "0 3 * * *"    # cron, in the operator's time zone (UTC by default)
  keep: 7                  # completed backups kept; the default
  template:
    valkeyName: my-valkey
    destination:
      s3:
        bucket: valkey-backups
        credentialsSecret:
          name: s3-credentials
```

Each run creates a `ValkeyBackup` named `<schedule name>-<unix time>`. Only
one runs at a time: a run that comes due while the last one is still going
waits for it. Runs missed while the operator was down make one backup when
it comes back, not one each. The oldest completed backups beyond `keep` are
deleted, and failed ones beyond the last three. Deleting them leaves their
files in the bucket. `suspend: true` stops new runs. `schedule` also takes
`@hourly`, `@daily` and `@every <duration>`.

## Restoring

Restore into a new `Valkey` with as many shards as the backup:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: my-valkey-restored
spec:
  nodes: 3
  replicas: 1
  restore:
    backupName: before-upgrade
```

The backup must be `Completed` and in the same namespace. Until it is, the
Valkey's `Restored` condition says what it waits for, and no pods start. The
operator then writes the backup's file list and its bucket credentials to a
`<name>-restore` ConfigMap and Secret, and starts the pods. Before the server
starts, an init container in each of the first `nodes` pods (pod `n` for
shard `n`) downloads that shard's RDB file into its empty data directory. It
also uses the file as the base of the append-only file, so the data loads
with any persistence mode. Those pods start as their shards' primaries, and
the others replicate them.

Once the cluster is ready, `Restored` turns `True` and the operator deletes
the ConfigMap and the Secret. A pod that starts on an empty volume after that
syncs from its shard instead of loading the backup again. An init container
never writes over a data directory that already holds data.

`restore` can only be set when the Valkey is created, and never changed. The
restored Valkey has its own password, not the backed-up one's. The restore
runs under the Valkey's service account, so with IAM-role credentials that
account needs to read the bucket.
