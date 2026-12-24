# valkey-operator documentation

valkey-operator deploys and manages [Valkey](https://valkey.io) on Kubernetes, as a
cluster or a single server.

## Start here

- [Getting started](getting-started.md): a running cluster, and how to connect to it
- [Installation](installation.md): Helm, plain manifests and OLM, and how CRDs are upgraded, for a whole cluster or some namespaces
- [Verifying releases](signing.md): checking the signatures on images, charts and manifests

## Configuring a cluster

- [Configuration](configuration.md): `extraConfig`, and which changes apply without a restart
- [Storage and persistence](storage.md): volumes, `emptyDir`, snapshots and append-only files
- [Authentication](authentication.md): the password, rotating it, and the operator's own users
- [ACL users](users.md): a `ValkeyUser` per application, with its own password, keys and commands
- [TLS](tls.md): certificates from cert-manager, and client certificates
- [Network policies](network-policies.md): who can connect, with Kubernetes, Calico or Cilium policies
- [Service meshes](service-mesh.md): running in Istio, in sidecar or ambient mode
- [Scheduling](scheduling.md): spreading pods over nodes and zones
- [Standalone with replicas](standalone-replicas.md): a standalone primary with replicas, failed over by the operator, for clients without cluster support
- [Sentinel and HAProxy](sentinel.md): a standalone primary with replicas, failed over by Sentinel, for clients without cluster support

## Running a cluster

- [Rollouts](rollouts.md): how pods are replaced without losing writes
- [Backups and restores](backups.md): to S3-compatible storage, on a schedule, and into a new Valkey
- [Hibernation](hibernation.md): stopping an idle cluster and keeping its data
- [Pausing](pausing.md): keeping the operator away during maintenance by hand
- [Monitoring and status](monitoring.md): metrics, alerts, conditions and what each node reports
- [Stream consumer groups](stream-consumer-groups.md): cleaning up dead consumers

## Contributing

- [Development](development.md): building and running the operator locally
- [Debugging with delve](debugging.md)

## Reference

Every field is listed in the [API reference](https://doc.crds.dev/github.com/hyperspike/valkey-operator).
