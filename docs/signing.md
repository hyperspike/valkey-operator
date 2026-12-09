# Verifying releases

Every release artifact is signed or attested by the release workflows:

| Artifact | cosign signature | GitHub build attestation | GPG `.prov` |
|---|---|---|---|
| `ghcr.io/hyperspike/valkey-operator`, `valkey-sidecar`, `valkey` images (the multi-platform tag and each platform's image) | yes | yes | |
| `ghcr.io/hyperspike/valkey-operator-bundle` (OLM bundle image) | yes | yes | |
| OCI Helm chart (`ghcr.io/hyperspike/valkey-operator:<tag>-chart`) | yes | yes | yes |
| Release files: `install.yaml`, `valkey-operator-<tag>-chart.tgz`, `valkey-operator-<tag>-bundle.tgz` | | yes | chart only |

The cosign signatures are keyless: they are made with the release workflow's
GitHub OIDC identity and logged in Rekor, so there is no public key to fetch.

## Images and OCI artifacts

```sh
LATEST=$(curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -cr .tag_name)

cosign verify ghcr.io/hyperspike/valkey-operator:$LATEST \
  --certificate-identity-regexp '^https://github.com/hyperspike/valkey-operator/\.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/hyperspike/valkey-operator:$LATEST -R hyperspike/valkey-operator
```

The same works for `valkey-sidecar:$LATEST`, `valkey-operator-bundle:$LATEST`
and the chart, `valkey-operator:${LATEST}-chart`. The `valkey` image is tagged
with the Valkey version, not the release. Images from v0.2.1 and
earlier are signed per platform only, so verify those by a platform's digest.

## Release files

```sh
gh release download $LATEST -R hyperspike/valkey-operator -p install.yaml
gh attestation verify install.yaml -R hyperspike/valkey-operator
```

The same works for the chart and bundle `.tgz` files.

## Helm chart provenance

Each release's chart is also signed with a GPG key, and its provenance file
(`valkey-operator-<tag>-chart.tgz.prov`) ships everywhere the chart does:

- in the OCI chart on `ghcr.io/hyperspike/valkey-operator`, as an
  `application/vnd.cncf.helm.chart.provenance.v1.prov` layer;
- on the GitHub release, next to the `.tgz`, which is where the classic Helm
  repository on GitHub Pages points.

The public key is [`KEYS`](../KEYS) at the root of the repository.

### Verifying a chart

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

Chart signing key fingerprint: `A621940587D578AD652531888448DB928F8DC1BF`

### How the chart is signed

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

### Setting up or rotating the key

```sh
export GNUPGHOME=$(mktemp -d /tmp/gnupg.XXXXXX)
PASS=$(openssl rand -base64 32)
gpg --batch --pinentry-mode loopback --passphrase "$PASS" \
  --quick-gen-key 'valkey-operator Helm chart signing <dan@hyperspike.io>' rsa4096 sign never
gpg --armor --export > KEYS
gpg --batch --pinentry-mode loopback --passphrase "$PASS" --armor --export-secret-keys \
  | gh secret set HELM_SIGNING_KEY -R hyperspike/valkey-operator
printf '%s' "$PASS" | gh secret set HELM_SIGNING_PASSPHRASE -R hyperspike/valkey-operator
gpg --fingerprint
```

Keep an offline backup of the secret key, commit `KEYS`, update the
fingerprint above, and remove `$GNUPGHOME`.

The key must not expire. Helm checks a key's expiry when it verifies a
chart, not as of the time the chart was signed. So once a key expires,
`--verify` fails for every chart it ever signed. If a key in `KEYS` does have
an expiry date, extend it (`gpg --quick-set-expire <fingerprint> never`),
then republish `KEYS` and the `HELM_SIGNING_KEY` secret before that date.

When rotating, append the new public key to `KEYS` (`gpg --armor --export >>
KEYS` instead of `>`) rather than replacing the old one, so older releases
still verify.
