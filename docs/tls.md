# TLS

Set `spec.tls: true` and point `spec.issuerRef` at a cert-manager issuer, in
the same form as a cert-manager `Certificate`:

```yaml
spec:
  tls: true
  issuerRef:
    name: ca-issuer
    kind: ClusterIssuer     # default: Issuer
    # group: cert-manager.io (set it for an external issuer)
```

Renewed certificates are loaded without restarting anything: Valkey checks its
certificate files every minute (`tls-auto-reload-interval`), and the external
access proxy watches its certificate directories. TLS therefore needs Valkey
9.1 or later when you set `spec.image`; older versions refuse to start with
that directive.

`spec.externalAccess.issuerRef` sets a different issuer for the external access
certificate; without it the server's issuer is used. `issuerRef` replaces the
deprecated `certIssuer` and `certIssuerType`, which still work. Set one or the
other, not both. Unlike `certIssuerType`, which defaults to `ClusterIssuer`,
`issuerRef.kind` defaults to `Issuer`, as in cert-manager. When migrating
`certIssuer: my-issuer` without a `certIssuerType`, write:

```yaml
issuerRef:
  name: my-issuer
  kind: ClusterIssuer
```

The operator emits an `IssuerKind` warning event when an `issuerRef` without a
kind names a ClusterIssuer but no Issuer exists in the namespace.

In a service mesh, which encrypts traffic between pods already, `spec.tls`
encrypts it a second time. See [Service meshes](service-mesh.md#tls) for
when to keep it.

## Client certificates

`spec.tlsClientAuth` asks clients for a certificate signed by the same CA as
the server's:

```yaml
spec:
  tls: true
  issuerRef:
    name: ca-issuer
  tlsClientAuth:
    mode: Required    # or Optional: check a certificate only if one is presented
    userFrom: CN      # optional: log the client in as the ACL user its CN names
```

With `Required`, a client without such a certificate can't connect at all.
With `userFrom: CN`, a client whose certificate's common name matches an ACL
user is logged in as that user during the handshake, without `AUTH`. A client
whose CN matches no user still has to `AUTH`. `userFrom` needs Valkey 9.0 or
later. As certificate-only logins are the point, give such users no password:

```sh
valkey-cli ... ACL SETUSER appuser on nopass ~app:* +@read +@write
```

Issue client certificates from the same issuer, for example:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: appuser
spec:
  commonName: appuser
  secretName: appuser-tls
  usages: [digital signature, key encipherment, client auth]
  issuerRef:
    name: ca-issuer
```

The operator gets its own certificate, `<name>-operator-client`, with the CN
`_operator` (its [internal user](authentication.md#internal-users)). The
probes, the preStop hook and the metrics exporter present the pod's server
certificate, and replicas and the cluster bus already do.

Setting or changing `tlsClientAuth` rolls the pods. `Required` can't be used
with the external access proxy, which presents no certificate to the pods:
use `Optional` there. Nor does it apply to the members of a global Valkey.
