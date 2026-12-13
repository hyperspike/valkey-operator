# Authentication

## The password

Clients authenticate as Valkey's `default` user, with the password in the
Secret named after the `Valkey` (key `password`), which the operator
generates. To use your own, point `spec.servicePassword` at a key in a Secret:

```yaml
spec:
  servicePassword:
    name: my-password
    key: password
```

`spec.anonymousAuth: true` runs without a password.

To give each application its own user, with its own password and only the
keys and commands it needs, see [ACL users](users.md).

### Rotating it

Change the password in the Secret. The operator adds the new password next to
the old one on every running node (`ACL SETUSER default >new`), so both work
while clients move over. It then rolls the pods, as described in
[Rollouts](rollouts.md), to drop the old one. A rotation waits for pods it
can't reach, and the cluster keeps running on the old password meanwhile.

## Internal users

The operator, the replicas and the metrics exporter don't use the clients'
password. Each node has three more users:

| User | Used by | May run |
|---|---|---|
| `_operator` | the operator | everything |
| `_replication` | a replica, to sync from its primary, and a node importing slots from another (Valkey 9) | everything: the import runs the moved keys' writes as this user |
| `_exporter` | the metrics sidecar | the read-only commands redis_exporter needs |

Their passwords are random. They live in the `<name>.auth-conf` Secret, which
the operator owns, and the ACL file the nodes start from, `users.acl` in the
same Secret, gives them only their SHA-256. A client's password therefore
grants none of what the cluster runs on. The ACL file defines the `default`
user, the internal users and the [ACL users](users.md). The operator reloads
it on every node when it changes, so users changed by hand with
`ACL SETUSER` don't last. The readiness and liveness probes and the preStop
hook authenticate as `default`.

A cluster created before the internal users gets them live: the operator adds
them to every running node, moves replication to `_replication`, and only then
rewrites `auth.conf`. No pod restarts. The exporter moves to `_exporter` with
the next rollout. A node that restarts before the kubelet refreshes its copy
of `auth.conf` comes back without the users. The operator notices when it
can't log in as `_operator`, and gives them back.

The members of a [global Valkey](design/multi-cluster.md) have no internal users: their
replicas sync across clusters, and each cluster's operator would generate
other passwords. Nor does a Valkey with `anonymousAuth`.

Don't change or delete the internal users by hand. To give them new
passwords, delete the three `*-password` keys from the `<name>.auth-conf`
Secret: the operator generates new ones and sets them on every node.

## Client certificates

With TLS, clients can also log in by certificate instead of a password: see
[Client certificates](tls.md#client-certificates).
