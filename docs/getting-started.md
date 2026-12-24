# Getting started

This creates a three-node Valkey Cluster and writes a key to it. You need a
Kubernetes cluster with a default StorageClass, `kubectl` and Helm 3.8 or later.

## 1. Install the operator

```sh
helm install valkey-operator oci://ghcr.io/hyperspike/charts/valkey-operator \
  --namespace valkey-operator-system --create-namespace --wait
```

[Installation](installation.md) covers the other ways to install it.

## 2. Create a cluster

```yaml
# valkey.yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: my-valkey
spec:
  nodes: 3
  volumePermissions: true
```

`nodes` is the number of primaries. `volumePermissions` makes the data volumes
writable for Valkey, which some storage needs.

```sh
kubectl apply -f valkey.yaml
kubectl wait valkey/my-valkey --for=jsonpath='{.status.ready}'=true --timeout=10m
```

## 3. Connect

The operator creates a Service and a Secret, both named after the `Valkey`. The
Secret's `password` key holds a generated password:

```sh
PASSWORD=$(kubectl get secret my-valkey -o jsonpath='{.data.password}' | base64 -d)
kubectl exec svc/my-valkey -c valkey -- \
  valkey-cli -c -a "$PASSWORD" --no-auth-warning SET hello world
kubectl exec svc/my-valkey -c valkey -- \
  valkey-cli -c -a "$PASSWORD" --no-auth-warning GET hello
```

Applications in the same namespace connect to `my-valkey:6379`. Use a client
that supports Valkey Cluster, or run a [standalone server](#standalone-server)
for one that doesn't.

To use your own password, point `spec.servicePassword` at a key in a Secret.
See [Authentication](authentication.md).

## 4. Clean up

```sh
kubectl delete -f valkey.yaml
```

The data volumes are kept unless you set a
[retention policy](storage.md#volumes). To delete them too:

```sh
kubectl delete pvc -l app.kubernetes.io/instance=my-valkey
```

## Standalone server

A `Valkey` is a Valkey Cluster by default. Set `spec.standalone` to run a single
server with cluster mode off (`cluster-enabled no`), for clients that don't
speak the cluster protocol:

```yaml
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: valkey
spec:
  standalone: true
```

The operator runs one pod and skips the cluster bootstrap; `nodes` is ignored.
`standalone` can't be changed after creation.

For replicas and failover without the cluster protocol, set
[`replicas`](standalone-replicas.md): the operator fails the primary over, and
the Valkey's Service follows it. Or add [`sentinel`](sentinel.md) as well:
Valkey Sentinel fails the primary over, and HAProxy behind the Valkey's Service
sends clients to it.

## Next steps

- Choose how data is saved: [Storage and persistence](storage.md)
- Encrypt connections: [TLS](tls.md)
- See what happens when you change a running cluster: [Rollouts](rollouts.md)
