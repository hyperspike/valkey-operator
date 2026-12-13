# valkey-operator

A Kubernetes operator that deploys and manages [Valkey](https://valkey.io), as a
cluster or a single server.

Read the documentation at [docs.hyperspike.io/valkey-operator](https://docs.hyperspike.io/valkey-operator/),
or in [`docs/`](docs/README.md).

## Quick start

Install the operator:

```sh
helm install valkey-operator oci://ghcr.io/hyperspike/charts/valkey-operator \
  --namespace valkey-operator-system --create-namespace --wait
```

Then create a cluster with three primaries:

```sh
kubectl apply -f - <<EOF
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: my-valkey
spec:
  nodes: 3
  volumePermissions: true
EOF
kubectl wait valkey/my-valkey --for=jsonpath='{.status.ready}'=true --timeout=10m
```

[Getting started](docs/getting-started.md) shows how to connect to it.

## Documentation

- [Getting started](docs/getting-started.md): a running cluster, and how to connect to it
- [Installation](docs/installation.md): Helm, plain manifests and OLM, and how CRDs are upgraded
- [Verifying releases](docs/signing.md): checking the signatures on images, charts and manifests
- [Configuration](docs/configuration.md): `extraConfig`, and which changes apply without a restart
- [Storage and persistence](docs/storage.md): volumes, `emptyDir`, snapshots and append-only files
- [Authentication](docs/authentication.md): the password, rotating it, and the operator's own users
- [ACL users](docs/users.md): a `ValkeyUser` per application, with its own password, keys and commands
- [TLS](docs/tls.md): certificates from cert-manager, and client certificates
- [Network policies](docs/network-policies.md): who can connect, with Kubernetes, Calico or Cilium policies
- [Service meshes](docs/service-mesh.md): running in Istio, in sidecar or ambient mode
- [Scheduling](docs/scheduling.md): spreading pods over nodes and zones
- [Rollouts](docs/rollouts.md): how pods are replaced without losing writes
- [Backups and restores](docs/backups.md): to S3-compatible storage, on a schedule, and into a new Valkey
- [Hibernation](docs/hibernation.md): stopping an idle cluster and keeping its data
- [Monitoring and status](docs/monitoring.md): metrics, conditions and what each node reports
- [Stream consumer groups](docs/stream-consumer-groups.md): cleaning up dead consumers
- [Development](docs/development.md): building and running the operator locally
- [Debugging with delve](docs/debugging.md)

Every field is listed in the [API reference](https://doc.crds.dev/github.com/hyperspike/valkey-operator).

## License

Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
