# Pausing

> Needs a release newer than v0.4.0.

Annotate a Valkey to make the operator leave it alone, so that it doesn't
undo maintenance you do by hand, such as restoring a backup:

```sh
kubectl annotate valkey my-cluster hyperspike.io/paused=true
```

Nothing is created, changed or repaired, and no server is sent a command,
until you remove the annotation:

```sh
kubectl annotate valkey my-cluster hyperspike.io/paused-
```

Wait for the `Paused` condition before you start, as a reconcile may still be
running:

```sh
kubectl wait valkey/my-cluster --for=condition=Paused
```

Pausing stops the operator, not the cluster. The pods keep running, and
Valkey still fails over to a replica by itself. Whatever was under way (a
rollout, a slot migration) stays where it is and goes on from there
afterwards. If it is an [operator upgrade](rollouts.md#operator-upgrades), the
Valkeys that wait for it keep waiting. The rest of the status isn't updated meanwhile, and the Valkey's
[stream consumer groups](stream-consumer-groups.md) aren't cleaned up.

Deleting a paused Valkey still deletes its pods: Kubernetes does that, not the
operator. To stop the pods and keep the data, use [hibernation](hibernation.md).
