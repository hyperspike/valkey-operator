# Installation

The operator installs with Helm, plain manifests or OLM.

## Helm

The chart is published as an OCI artifact:

```sh
helm install valkey-operator --namespace valkey-operator-system --create-namespace oci://ghcr.io/hyperspike/charts/valkey-operator
```

and in a classic Helm repository, for tools that don't support OCI:

```sh
helm repo add valkey-operator https://hyperspike.github.io/valkey-operator
helm repo update
helm install valkey-operator valkey-operator/valkey-operator --namespace valkey-operator-system --create-namespace
```

A chart's version is the release tag without its `v`: release `v0.4.0` is
chart `0.4.0`. Releases up to v0.3.0 published the chart as
`oci://ghcr.io/hyperspike/valkey-operator` with versions like `v0.3.0-chart`;
those stay where they are, and need `--version v0.3.0-chart`.

Charts are signed: pass `--verify --keyring <keyring>` to check one against
[`KEYS`](../KEYS). Images, the chart, the OLM bundle and the release files are
also signed with cosign or carry GitHub build attestations; see
[Verifying releases](signing.md).

## Kubernetes manifests

To install the valkey-operator, all you need to do is run the following command:

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)
curl -sL https://github.com/hyperspike/valkey-operator/releases/download/$LATEST/install.yaml | kubectl create -f -
```

## OLM

Each release publishes an [OLM](https://olm.operatorframework.io) bundle
image, `ghcr.io/hyperspike/valkey-operator-bundle:<tag>`, and attaches the
bundle manifests to the release as `valkey-operator-<tag>-bundle.tgz`. To
install a bundle into a cluster that runs OLM:

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)
operator-sdk run bundle ghcr.io/hyperspike/valkey-operator-bundle:$LATEST --namespace valkey-operator-system
```

The bundle installs the operator for all namespaces and runs it with
`--install-crds=false`, since OLM manages the CRDs. `make bundle` generates
and validates a bundle locally, in `bundle/`.

## In some namespaces only

> Needs a release newer than v0.4.0.

By default the operator manages Valkeys in every namespace. Set
`watchNamespaces` to have it work in a few:

```sh
helm install valkey-operator oci://ghcr.io/hyperspike/charts/valkey-operator \
  --namespace valkey-operator-system --create-namespace \
  --set 'watchNamespaces={team-a,team-b}'
```

It then gets a Role in each of them, which must exist, instead of a
ClusterRole. The operator sees no other namespace, and can't read or write
anything in one. Some things differ:

- The operator doesn't install or upgrade the CRDs, since they belong to the
  whole cluster. Helm installs them the first time and never again, so apply
  the new ones yourself when you upgrade:
  `helm show crds oci://ghcr.io/hyperspike/charts/valkey-operator | kubectl apply --server-side -f -`
- It can't read nodes or StorageClasses. `status.nodes` has no zones,
  replicas aren't placed by zone, and `StorageSynced` doesn't notice a
  `spec.storage` that only changes between a named StorageClass and the
  default one.
- It can't read ClusterIssuers. When an `issuerRef` without a `kind` names no
  Issuer in the namespace, the `IssuerKind` warning can't tell whether a
  ClusterIssuer of that name exists, so it only says to set
  `kind: ClusterIssuer` if one does.

Installing still takes the rights of a cluster admin: the CRDs, and the
ClusterRole that lets the operator check who reads its metrics, are
cluster-scoped. Don't run two operators on the same namespace.

Without the chart, set the operator's `WATCH_NAMESPACE` environment variable to
the namespaces, separated by commas, and grant it the Role in
[`config/namespaced/rbac`](../config/namespaced/rbac/role.yaml) in each.
`config/namespaced` is a kustomize overlay that does it for the operator's own
namespace.

## CRDs

The operator installs and upgrades its CustomResourceDefinitions itself at
startup, with server-side apply, so the schema always matches the running
version. That includes Helm installs, where Helm would otherwise never
upgrade a chart's CRDs. The manifests and the chart still ship the CRDs for
the first install. When the operator is rolled back, it leaves a CRD that a
newer version applied untouched. Pass `--install-crds=false` when something
else manages the CRDs (OLM, say); the operator then needs no RBAC on
`customresourcedefinitions` beyond what you grant it.
