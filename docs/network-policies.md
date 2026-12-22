# Network policies

> `spec.networkPolicy` needs a release newer than v0.3.1.

`spec.networkPolicy` has the operator write an ingress policy for the Valkey
pods, named after the Valkey:

```yaml
spec:
  networkPolicy:
    enabled: true
    type: Kubernetes        # or Calico, Cilium
    clients:                # who may connect on 6379; default: the Valkey's namespace
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: web
      podSelector:
        matchLabels:
          app: frontend
    metrics:                # who may scrape 9121; default: every pod in the cluster
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
```

The policy always lets in:

* the Valkey's own pods (nodes, surge pods and the external access proxy) on
  6379 and the cluster bus port 16379;
* with [`sentinel`](sentinel.md#what-works-with-it), the Sentinels' and
  HAProxy's ports too, as the policy guards those pods as well;
* the operator's namespace on 6379, so it can bootstrap and check the cluster;
* `clients` on 6379, by default every pod in the Valkey's namespace;
* `metrics` on the exporter port 9121, when `prometheus` or `serviceMonitor`
  is set, by default every pod in the cluster.

`clients` and `metrics` take Kubernetes `NetworkPolicyPeer`s
(`podSelector`, `namespaceSelector`, `ipBlock`); for Calico and Cilium they
are translated into those projects' selectors. An `ipBlock` may not match
the same traffic everywhere: Cilium matches CIDRs only against traffic from
outside the cluster, never pods, and Calico matches pod IPs too. Use pod and
namespace selectors for in-cluster clients. With `externalAccess` of type
`LoadBalancer`, or for a member of a global Valkey, 6379 and 16379 are open to
any source, since the traffic comes through LoadBalancers or from other
clusters. With `type: Cilium` a ClusterMesh member instead lets in the
Valkey's pods and the operator of every cluster in the mesh, by label. Egress
is not restricted.

In an Istio ambient mesh, set `serviceMesh: IstioAmbient`: ambient delivers
all traffic between mesh pods to port 15008, which the policy then opens to
every source it lets in. Without it, the policy cuts the nodes off from each
other. A tunnel on 15008 can reach any port of the pod, so the policy then no
longer keeps clients off the cluster bus (16379) or the exporter (9121).
Restrict those with an Istio `AuthorizationPolicy`. See
[Service meshes](service-mesh.md#ambient-mode).

| type | object | needs |
|------|--------|-------|
| `Kubernetes` | `networking.k8s.io/v1` `NetworkPolicy` | any CNI that enforces policies |
| `Calico` | `projectcalico.org/v3` `NetworkPolicy` | the Calico API server |
| `Cilium` | `cilium.io/v2` `CiliumNetworkPolicy` | Cilium |

If the cluster doesn't serve the chosen type's API, the operator emits a
`NetworkPolicyUnsupported` warning event and keeps whatever policy it applied
before. Changing the type replaces the policy; turning it off deletes it.
The operator watches the policies it writes and puts back any that are
edited or deleted. Calico and Cilium policies are only watched if their API
was served when the operator started; otherwise a hand edit is undone at the
next reconcile.
