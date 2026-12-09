# Helm chart signing

Each release's chart is signed with a GPG key, and its provenance file
(`valkey-operator-<tag>-chart.tgz.prov`) ships everywhere the chart does:

- in the OCI chart on `ghcr.io/hyperspike/valkey-operator`, as an
  `application/vnd.cncf.helm.chart.provenance.v1.prov` layer;
- on the GitHub release, next to the `.tgz`, which is where the classic Helm
  repository on GitHub Pages points.

The public key is [`KEYS`](../KEYS) at the root of the repository.

## Verifying a chart

Helm reads a binary keyring, not an armored key, so convert `KEYS` first:

```sh
curl -sL https://raw.githubusercontent.com/hyperspike/valkey-operator/main/KEYS | gpg --dearmor > valkey-operator.gpg
gpg --show-keys valkey-operator.gpg   # check the fingerprint against the one below
```

Then pass `--verify` when you pull or install:

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)

# OCI
helm pull oci://ghcr.io/hyperspike/valkey-operator --version ${LATEST}-chart --verify --keyring valkey-operator.gpg

# classic repository
helm repo add valkey-operator https://hyperspike.github.io/valkey-operator
helm install valkey-operator valkey-operator/valkey-operator --version ${LATEST}-chart \
  --namespace valkey-operator-system --create-namespace --verify --keyring valkey-operator.gpg
```

Helm refuses the chart if the signature or the chart's digest doesn't match.
Charts released before signing started have no `.prov`, and `--verify` fails
for them.

Signing key fingerprint: `FINGERPRINT`

## How releases are signed

`.github/workflows/publish.yaml` packages the chart in a job that can only
read the repository. It turns the armored key in the `HELM_SIGNING_KEY`
secret into a binary keyring in a temporary directory, runs
`make helm-package` with `HELM_SIGN_KEY`, `HELM_KEYRING` and
`HELM_PASSPHRASE_FILE`, checks the result with `make helm-verify` against
`KEYS`, and removes the key. A second job, which never sees the key,
verifies the chart again, pushes it with `make helm-push`, and attaches the
`.tgz` and `.prov` to the release. The same split is used by
argoproj/argo-helm.

A release fails if the secrets are missing or the signature doesn't match
`KEYS`, rather than publishing an unsigned chart.

## Setting up or rotating the key

```sh
export GNUPGHOME=$(mktemp -d /tmp/gnupg.XXXXXX)
PASS=$(openssl rand -base64 32)
gpg --batch --pinentry-mode loopback --passphrase "$PASS" \
  --quick-gen-key 'valkey-operator Helm chart signing <dan@hyperspike.io>' rsa4096 sign 3y
gpg --armor --export > KEYS
gpg --batch --pinentry-mode loopback --passphrase "$PASS" --armor --export-secret-keys \
  | gh secret set HELM_SIGNING_KEY -R hyperspike/valkey-operator
printf '%s' "$PASS" | gh secret set HELM_SIGNING_PASSPHRASE -R hyperspike/valkey-operator
gpg --fingerprint
```

Keep an offline backup of the secret key, commit `KEYS`, update the
fingerprint above, and remove `$GNUPGHOME`. When rotating, append the new
public key to `KEYS` instead of replacing the old one, so older releases still
verify.
