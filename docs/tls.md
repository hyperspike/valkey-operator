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
