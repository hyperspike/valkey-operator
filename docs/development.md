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
