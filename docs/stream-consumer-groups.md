# Stream consumer groups

Valkey never deletes stream consumers. Clients usually name theirs after the
pod, so every rollout leaves dead consumers behind, often still holding
pending entries nobody will acknowledge. A `ValkeyStreamGroup` (short name
`vsg`) cleans them up:

```yaml
apiVersion: hyperspike.io/v1
kind: ValkeyStreamGroup
metadata:
  name: orders-workers
spec:
  valkeyRef:
    name: my-cluster
  stream: orders
  group: workers
  create: true          # XGROUP CREATE ... MKSTREAM if the group is missing
  reap:
    idleAfter: 10m      # stale after 10m without a command (0s turns this off)
    podSelector:        # optional: also stale once no such pod exists
      matchLabels:
        app: worker
    pending: claim      # claim (default) or drop
    claimTo: reaper     # the consumer that receives the pending entries
  interval: 1m
```

Every `interval` the operator lists the group's consumers. A consumer is stale
when its `idle` time (the time since its last command, successful or not) is
over `idleAfter`, or, with `podSelector`, when its name matches no selected
pod's name, hostname or IP. It is never judged on `inactive`, which only moves
on successful reads, so a worker that keeps polling a quiet stream is kept.

`idle` counts from when the consumer's last command was issued, so it keeps
growing while a client sits blocked in `XREADGROUP` or works on an entry.
Make `idleAfter` longer than your clients' `BLOCK` timeout and the longest
they spend on one entry, and don't use `BLOCK 0`: a worker blocked or busy
for longer than `idleAfter` is reaped, and its in-progress entries are moved
to `claimTo`. With `podSelector`, a consumer is only reaped for matching no
pod once it has been idle for 30s, and pods are read from the API server
rather than the operator's cache, so a just-started worker isn't mistaken
for a gone one.

With `pending: claim`, a stale consumer's pending entries are moved to
`claimTo` with `XCLAIM` before `XGROUP DELCONSUMER` deletes it, so no entry
loses its tracking; a worker can take them over with `XAUTOCLAIM`. The
`claimTo` consumer itself is never reaped. With `pending: drop` the entries
are deleted with the consumer. `status` reports the consumers and pending
entries left, and running totals of consumers reaped and entries reclaimed or
dropped; the same totals are exported as `valkey_stream_consumers_reaped_total`,
`valkey_stream_pending_reclaimed_total` and `valkey_stream_pending_dropped_total`.
Checks that failed are counted in `valkey_stream_group_errors_total`.

The stream, group and `valkeyRef` can't be changed, and deleting a
`ValkeyStreamGroup` leaves the group in Valkey as it is.
