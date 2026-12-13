# ACL users

A `ValkeyUser` declares one [Valkey ACL user](https://valkey.io/topics/acl/)
on a `Valkey` in the same namespace. Each application can then have its own
credentials, limited to its own keys and commands, and losing one means
rotating one password, not every client's.

```yaml
apiVersion: hyperspike.io/v1
kind: ValkeyUser
metadata:
  name: orders-svc
spec:
  valkeyRef:
    name: cache
  keys: ["orders:*"]          # ~orders:*
  channels: ["orders.*"]      # &orders.*
  commands: ["+@connection", "+@read", "+@write", "-@dangerous"]
```

Most client libraries send `PING` to check their connections, and `PING` is
in `@connection`, not in `@read` or `@write`. `AUTH` and `HELLO` always work.

```console
$ kubectl get valkeyusers
NAME         VALKEY   USERNAME     SECRET                    READY   AGE
orders-svc   cache    orders-svc   orders-svc-valkey-user    True    40s
```

A user starts with no keys, no channels and no commands. These fields grant
them:

| Field | Meaning |
|---|---|
| `username` | The ACL user's name. Defaults to the `ValkeyUser`'s name. It can't be changed. |
| `enabled` | `false` turns the user off: it can't log in, and its open connections stay open. Defaults to `true`. |
| `keys` | Key patterns. `orders:*` and `~orders:*` grant read and write, `%R~logs:*` read only, `%W~logs:*` write only. |
| `channels` | Pub/Sub channel patterns: `orders.*` or `&orders.*`. |
| `commands` | Commands and categories to allow or deny, in order: `+@read`, `+get`, `-@dangerous`, `+config\|get`. |
| `rules` | Raw ACL rules, applied last, for anything the fields above don't cover. A selector such as `(~logs:* +get)` is one item. |
| `passwordSecret` | The Secret and key holding the password. See below. |
| `rotationGracePeriod` | How long the previous password keeps working after it changes. Defaults to `5m`. |

The password and whether the user is on are set by `passwordSecret` and
`enabled` only. `rules` refuses `on`, `off`, `nopass`, `resetpass`, `reset`,
and rules starting with `>`, `<`, `#` or `!`.

## The password

Without `passwordSecret`, the operator generates a password into a Secret
named `<name>-valkey-user`, which the `ValkeyUser` owns. Next to the password,
the Secret holds what a client needs to connect:

| Key | Example |
|---|---|
| `username` | `orders-svc` |
| `password` | 32 random characters |
| `host` | `cache.default.svc` |
| `port` | `6379` |
| `uri` | `redis://orders-svc:<password>@cache.default.svc:6379` (`rediss://` with TLS) |

With TLS, clients also need the CA, which is in the Valkey's `<name>-tls`
Secret (see [TLS](tls.md)).

To use your own password, name a Secret and key:

```yaml
spec:
  passwordSecret:
    name: orders-svc-valkey
    key: password   # the default
```

Valkey stores the password's SHA-256 only, so `ACL LIST` never shows it.

### Rotating it

Change the password in the Secret. To rotate a generated password, delete
the generated Secret: the operator generates a new one.

The user then has both passwords for `rotationGracePeriod`, so clients can
pick up the new one before the old one stops working. Clients that read
the Secret as a mounted file see the change within the kubelet's sync
period, usually a minute. Clients that read it from an environment variable
need a restart. After the grace period, the operator drops the old password.
Connections that are already open stay open.

When a password has leaked, set `rotationGracePeriod: 0s` before changing it,
and the old password stops working as soon as every node has the new one.

## How it works

The operator writes the default user, its own
[internal users](authentication.md#internal-users) and every `ValkeyUser` of a
Valkey into one ACL file, `users.acl`. The file lives in the Valkey's
`<name>.auth-conf` Secret, and the pods mount it. Each server starts with
`aclfile` pointing at it, so the users survive restarts and are the same on
primaries and replicas (Valkey doesn't replicate ACLs).

When a user or its password changes, the operator rewrites the file. It then
has each node run `ACL LOAD` once the kubelet has refreshed that node's copy.
To tell the copies apart, the file ends with a user named after its revision,
`_revision-<hash>`, which is off and has no password. The revision every node
runs is `status.aclRevision` on the `Valkey`. Its `UsersApplied` condition
says which nodes are still behind.

`ACL LOAD` keeps the connections of users whose rules changed, and closes
those of users that were removed.

The file is the only source of truth. The operator never runs `ACL SAVE`,
and it doesn't add these users with `ACL SETUSER`. A user added or changed by
hand on a node is gone at the next load.

### Checking the rules

A node refuses to start from an ACL file with an error in it. So before a
user goes into the file, the operator tries its rules on one node, on a
throwaway user that stays off and is deleted straight away. Rules that Valkey
refuses, such as an unknown command, set the `ValkeyUser`'s `Accepted`
condition to `False` with Valkey's error. The nodes keep running the rules the
user had before, and a new user isn't created until its rules are accepted.
`enabled` doesn't wait for the check: turning a user off takes effect even
while its new rules are refused or the Valkey isn't ready.

### The first user on an older cluster

Pods started by an operator from before `ValkeyUser` read their users from
`auth.conf` and have no ACL file to load. Creating the first `ValkeyUser` of
such a Valkey rolls its pods once, one at a time, as described in
[Rollouts](rollouts.md). The operator doesn't restart them for the ACL file
alone: until a `ValkeyUser` needs it, each pod picks it up on its next
restart.

## Status

| Condition | True when |
|---|---|
| `SecretReady` | the password Secret holds a password |
| `Accepted` | Valkey accepted the rules of the current `spec` (`status.acceptedGeneration`) |
| `Ready` | every node runs the user as the spec and Secret have it |

`Ready` is `False` with reason:

- `WaitingForValkey`: the Valkey doesn't exist or isn't ready yet.
- `Unsupported`: the Valkey allows anonymous access, or is a member of a
  [global Valkey](design/multi-cluster.md). Neither has ACL users.
- `Conflict`: another `ValkeyUser` of the same Valkey defines the same
  username. The oldest one wins. Once it is deleted, the next takes the
  username over with its own password and rules: nothing of the deleted
  one's, not even through the rotation grace period.
- `SecretMissing`: the password Secret or its key doesn't exist.
  `SecretConflict` on `SecretReady` means a Secret of the generated name
  exists that this `ValkeyUser` doesn't own. The operator leaves it alone.
- `InvalidRules`: see [Checking the rules](#checking-the-rules).
- `Applying`: the user is on its way to the nodes.
- `Deleting`: see below.

## Deleting a user

A `ValkeyUser` has a finalizer. Deleting it takes the user out of the ACL
file, and the object goes away once every node has loaded the file without
it. That closes the user's open connections. If the Valkey is gone, being
deleted or hibernating, the `ValkeyUser` is released right away: a hibernating
Valkey rewrites its ACL file before it starts its pods again. A paused Valkey
holds the deletion until it is resumed.

Delete the `ValkeyUser`s before uninstalling the operator. Without the
operator, nothing removes the finalizer:
`kubectl patch valkeyuser <name> --type merge -p '{"metadata":{"finalizers":null}}'`
releases one by hand.

## Limits

- The `default` user keeps the Valkey's password (see
  [Authentication](authentication.md)). The operator doesn't restrict it
  when `ValkeyUser`s exist.
- `default`, and every username starting with `_`, are reserved for the
  operator.
- A `ValkeyUser` names a Valkey in its own namespace.
- Every user of a Valkey is in one Secret, and a Secret holds at most 1 MiB.
  That is several thousand users.
