# Verifying releases

Every release artifact is signed or attested by the release workflows:

| Artifact | cosign signature | GitHub build attestation | GPG `.prov` |
|---|---|---|---|
| `ghcr.io/hyperspike/valkey-operator`, `valkey-sidecar`, `valkey` images (the multi-platform tag and each platform's image) | yes | yes | |
| `ghcr.io/hyperspike/valkey-operator-bundle` (OLM bundle image) | yes | yes | |
| OCI Helm chart (`ghcr.io/hyperspike/charts/valkey-operator:<version>`) | yes | yes | yes |
| Release files: `install.yaml`, `valkey-operator-<version>.tgz`, `valkey-operator-<tag>-bundle.tgz` | | yes | chart only |

`<version>` is the chart's version, the release tag without its `v`: release
`v0.4.0` is chart `0.4.0`. Up to v0.3.0 the chart was
`ghcr.io/hyperspike/valkey-operator:<tag>-chart` and the release file
`valkey-operator-<tag>-chart.tgz`.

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
and the chart, `charts/valkey-operator:${LATEST#v}`. The `valkey` image is tagged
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
(`valkey-operator-<version>.tgz.prov`) ships everywhere the chart does:

- in the OCI chart on `ghcr.io/hyperspike/charts/valkey-operator`, as an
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
helm pull oci://ghcr.io/hyperspike/charts/valkey-operator --version ${LATEST#v} --verify --keyring valkey-operator.gpg

# classic repository
helm repo add valkey-operator https://hyperspike.github.io/valkey-operator
helm install valkey-operator valkey-operator/valkey-operator --version ${LATEST#v} \
  --namespace valkey-operator-system --create-namespace --verify --keyring valkey-operator.gpg
```

Helm refuses the chart if the signature or the chart's digest doesn't match.
Charts released before signing started have no `.prov`, and `--verify` fails
for them.

Chart signing key fingerprint: `55BFF4B5AB35D4F36BE2AB6A5B950B7F0061721A`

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

forge-operator and valkey-operator sign their charts with the same key, and
both commit the same `KEYS`. Its secret half and passphrase are the
hyperspike organization secrets `HELM_SIGNING_KEY` and
`HELM_SIGNING_PASSPHRASE`, which only those two repositories can use.

`hack/chart-signing-key.sh`, the same script in both repositories, creates
an RSA 4096 key in a temporary GnuPG home, sets the organization secrets with
`gh`, and appends the public key to `KEYS`. It also deletes any repository
secrets with those names, since they would override the organization's.
Setting organization secrets needs the `admin:org` scope:

```sh
gh auth refresh -h github.com -s admin:org
BACKUP=~/hyperspike-helm-signing-key.asc hack/chart-signing-key.sh
```

`BACKUP` writes the secret key and its passphrase to a file to keep offline;
without it, the only copy is the organization secret, which can't be read
back. `KEY_UID='name <email>'`, `ORG` and `REPOS` override the defaults.
Then copy `KEYS` to the other repository, commit it in both, and update the
fingerprint above in both.

The key doesn't expire. Helm checks a key's expiry when it verifies, not
when the chart was signed, so once a key expires `--verify` fails for every
chart it signed. To rotate, run the script again: it appends the new public
key to `KEYS` instead of replacing the old one, so older releases still
verify.

To store a key you already have instead:

```sh
gpg --armor --export-secret-keys <fingerprint> | gh secret set HELM_SIGNING_KEY \
  -o hyperspike --visibility selected --repos forge-operator,valkey-operator
gh secret set HELM_SIGNING_PASSPHRASE \
  -o hyperspike --visibility selected --repos forge-operator,valkey-operator   # prompts for it
gpg --armor --export <fingerprint> >> KEYS
```
