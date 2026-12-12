# Service meshes

Valkey runs in an Istio mesh, in sidecar or ambient mode, without an Istio
mode in the operator. The operator doesn't create any Istio objects: mTLS
and access policy are left to whoever runs the mesh. This page covers what
the operator does so the mesh works, and what you set up yourself.

Most of it applies to other meshes, such as Linkerd, that read the same
Service and pod fields.

## What the operator does for you

* **Every port is plain TCP to the mesh.** The Valkey ports are named
  `tcp-valkey` and `tcp-valkey-bus`, and every Service port sets
  `appProtocol` (`tcp`, or `http` for the exporter's 9121). Istio doesn't
  sniff them, and doesn't put its experimental Redis proxy in front of them,
  which would refuse `CLUSTER MEET` and `CLUSTER FAILOVER`.
* **The cluster bus is on a Service.** The headless Service lists both 6379
  and 16379, with `publishNotReadyAddresses`, so a sidecar treats traffic to
  a pod's IP on either port as mesh traffic, and nodes can find each other
  before they are ready.
* **Nodes announce their pod IP.** Each node passes its pod IP to Valkey as
  `cluster-announce-ip` and `replica-announce-ip`. A sidecar re-sends every
  inbound connection from `127.0.0.6`. Without these settings, a primary
  would list its replicas at that address, and the preStop hook's handover
  to a replica would go nowhere. Clusters created by an operator from before
  this change start announcing their pod IP at their next rollout. That
  rollout has to have another reason, as this change alone restarts no pod.
* **Probes run in the container.** They connect to `localhost`, so a mesh
  doesn't rewrite or block them.
* **Startup and shutdown reach other nodes.** When a node starts, it asks
  its peers whether a replica took over its slots before it decides to
  start or hold back. The preStop hook connects to a replica to hand the
  slots over. In sidecar mode both go through the sidecar, so it has to be
  up before Valkey starts and still be up while the hook runs. See
  [Sidecar mode](#sidecar-mode).

## Putting the pods in the mesh

Mesh settings are read from a pod when it is created. Set them with
`podMetadata`, which only goes on the Valkey pods. Labels on the Valkey
itself are copied to every object it owns, Services included.

```yaml
spec:
  podMetadata:
    labels:
      istio.io/dataplane-mode: ambient     # or sidecar.istio.io/inject: "true"
      istio.io/use-waypoint: none
    annotations:
      proxy.istio.io/config: |
        holdApplicationUntilProxyStarts: true
```

A change to `podMetadata` restarts the pods, one at a time, as described in
[Rollouts](rollouts.md). `podMetadata` can't override the labels the
operator selects its pods by. The external access proxy has its own,
`externalAccess.proxy.podMetadata`. See [Exposing Valkey outside the
mesh](#exposing-valkey-outside-the-mesh).

## Sidecar mode

* **Put the operator in the mesh.** The operator connects to every pod's IP
  on 6379. Under `STRICT` mTLS, a sidecar refuses those connections unless the
  operator has a sidecar of its own. Label the operator's namespace for
  injection. The operator has no webhooks, so it needs no port exclusions.
  If it has to stay outside the mesh, let plaintext in on the pods' 6379:

  ```yaml
  apiVersion: security.istio.io/v1
  kind: PeerAuthentication
  metadata:
    name: valkey-cache
    namespace: apps
  spec:
    selector:
      matchLabels:
        app.kubernetes.io/name: valkey
        app.kubernetes.io/instance: cache
    mtls:
      mode: STRICT
    portLevelMtls:
      6379:
        mode: PERMISSIVE
  ```

  `portLevelMtls` takes the container port, not the Service port.
* **Prometheus outside the mesh.** The same `PeerAuthentication`, with
  `9121: {mode: PERMISSIVE}`, lets it scrape the exporter.
* **Startup and shutdown order.** Native sidecars, the default since Istio
  1.27, start before the Valkey container and stop after it. So a starting
  node can reach its peers, and the preStop hook can still reach a replica.
  On an older Istio, or with native sidecars turned off, you need both of
  these settings:
  * `holdApplicationUntilProxyStarts`, as above. Without it, a node that
    restarts after a crash can't reach its peers. It then can't tell
    whether a replica took over its slots, and may start or hold back when
    it shouldn't.
  * A drain period for the proxy, for example `terminationDrainDuration`, so
    the proxy outlasts the preStop hook.
* **Keep `PILOT_ENABLE_REDIS_FILTER` off** (the default). With it on, Istio
  would put a Redis proxy in front of ports that declare `redis`. The
  operator declares `tcp`, but a Service of your own might declare `redis`.

## Ambient mode

Ambient suits Valkey well. ztunnel carries any TCP between pods in the mesh,
by pod IP, without protocol sniffing or a per-pod proxy.

* **Network policies.** Ambient delivers all traffic between mesh pods to port
  15008 (HBONE). A [network policy](network-policies.md) that doesn't open it
  cuts the nodes off from each other, from the operator and from clients.
  Set `serviceMesh` to open it to every source the policy lets in:

  ```yaml
  spec:
    networkPolicy:
      enabled: true
      serviceMesh: IstioAmbient
  ```

  A tunnel on 15008 can reach any port of the pod, so with this the policy
  only decides who reaches the pods, not which ports: any client it lets in
  can also reach the cluster bus (16379) and the exporter (9121). Keep
  those to the Valkey's own pods and Prometheus with an `AuthorizationPolicy`,
  for example:

  ```yaml
  apiVersion: security.istio.io/v1
  kind: AuthorizationPolicy
  metadata:
    name: my-valkey
  spec:
    selector:
      matchLabels:
        app.kubernetes.io/instance: my-valkey
        app.kubernetes.io/component: valkey
    action: ALLOW
    rules:
    - to:
      - operation:
          ports: ["6379"]
    - from:
      - source:
          # The Valkey's pods run as a service account named after it.
          principals: ["cluster.local/ns/my-ns/sa/my-valkey"]
      to:
      - operation:
          ports: ["16379"]
    - from:
      - source:
          namespaces: ["monitoring"]
      to:
      - operation:
          ports: ["9121"]
  ```

* **No waypoints.** Waypoints have no Redis features, and they only handle
  traffic sent to a Service. A cluster client's first connection would go
  through one, but the `MOVED` redirects to pod IPs and the cluster bus would
  not. Label the pods `istio.io/use-waypoint: none`.
* **Restarting ztunnel drops connections.** ztunnel can't hand open
  connections to the next ztunnel. Every replication and bus link on the
  node is reset. Roll ztunnel by draining one node at a time, which the
  Valkey's PodDisruptionBudget already paces.
* **The operator and Prometheus** need to be in the mesh too, or be let in
  with `PERMISSIVE`, as in sidecar mode.

## TLS

The mesh already encrypts traffic between mesh pods. With
[`spec.tls`](tls.md) on as well, everything is encrypted twice. Turn
`spec.tls` off when every client is in the mesh. Keep it on for clients
outside the mesh, or when the certificates themselves matter to you, for
example for [client certificates](tls.md#client-certificates). In ambient
mode there is no way to keep only some ports out of the mesh. The pod is
either in it (`istio.io/dataplane-mode: ambient`) or out of it (`none`).

## Exposing Valkey outside the mesh

Traffic from a LoadBalancer comes from outside the mesh. Under `STRICT` mTLS,
keep the external access proxy's pods out of the mesh:

```yaml
spec:
  externalAccess:
    enabled: true
    type: Proxy
    proxy:
      podMetadata:
        labels:
          sidecar.istio.io/inject: "false"   # or istio.io/dataplane-mode: none
```

The proxy then reaches the nodes as a client from outside the mesh, so
6379 on the nodes needs `PERMISSIVE`, as for the operator above.

## Not supported

* **Global Valkeys over an Istio multi-network mesh.** The members of a
  [global Valkey](design/multi-cluster.md) reach each other by pod IP or by their
  LoadBalancer IPs, not through east-west gateways.
* **Policy objects.** The operator never creates `PeerAuthentication`,
  `AuthorizationPolicy` or other Istio objects. An `AuthorizationPolicy`
  for Valkey can only use L4 fields (principals, namespaces and ports), as
  the traffic is not HTTP.
