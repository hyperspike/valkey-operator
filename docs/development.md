# Development

## Prerequisites

- go version v1.22.0+
- docker version 17.03+.
- kubectl version v1.11.3+.
- Access to a Kubernetes v1.11.3+ cluster.

## Quick start

Deploy kubernetes locally using minikube, and install the controller:

```sh
make quickstart
```

and optionally, turn on TLS and Prometheus:

```sh
make quickstart TLS=1 PROMETHEUS=1
```

To delete the cluster:

```sh
make minikube-delete
```

## Building and deploying

Run `make help` for more information on all potential `make` targets

More information can be found via the [Kubebuilder Documentation](https://book.kubebuilder.io/introduction.html)

To step through the operator with delve in a local cluster, see
[Debugging the operator with delve](debugging.md).

Spool up a local cluster:

```sh
make minikube
```

Proxy to the registry on the local cluster:

```sh
make registry-proxy
```

And deploy the operator:

```sh
export REGISTRY=localhost:5000; export VERSION=1; \
    make docker-build; make docker-push; \
    make build-installer; kubectl apply -f dist/install.yaml
```

## Tests

| Command | Runs |
|---|---|
| `make test` | unit tests and envtest, with the race detector. `ENVTEST_K8S_VERSION` picks the Kubernetes version |
| `make lint` | golangci-lint, and [kube-api-linter](https://github.com/kubernetes-sigs/kube-api-linter) on `api/` |
| `make govulncheck` | known vulnerabilities in what the code calls |
| `make test-alerts` | the Prometheus alerts, with promtool in a container |
| `make test-e2e` | the e2e suites, on the cluster of the current kubectl context |
| `make e2e-local` | the e2e suites, on minikube profile `vk-validate`, which it starts if needed |

`E2E_LABEL_FILTER` picks e2e suites: `pr` is what runs on pull requests,
`upgrade` goes from the last release (or `E2E_UPGRADE_FROM`) to the working
tree, and `chaos` kills, wipes and cuts off primaries. `chaos` installs
[Chaos Mesh](https://chaos-mesh.org) and expects nodes that run containerd.
Pull requests don't run `chaos`; the nightly run has everything.

`make e2e-local` runs them on a minikube profile of their own (`PROFILE`,
`vk-validate` by default), through a kubeconfig of its own, so the current
context is neither used nor changed. `E2E_FOCUS` picks tests by name, as in
`make e2e-local E2E_FOCUS='rolls a cluster'`. It refuses to start while
another e2e run is in progress: each run deploys the operator into
`valkey-operator-system` and deletes it at the end. `make e2e-local-down`
deletes the profile.

## Logging

- Return an error, wrapped with what was being done
  (`fmt.Errorf("applying the Service: %w", err)`), and don't log it as well:
  controller-runtime logs what a reconcile returns.
- Info is for what the operator changes: a child applied, a failover, a
  rollout step.
- `V(1)` is for what a reconcile finds or waits for, which would repeat on
  every one. `--zap-log-level=debug` shows it.
- Log Kubernetes objects with `klog.KObj` or `klog.KRef`.
