#!/usr/bin/env bash
# Creates the key hyperspike releases sign their Helm charts with, appends
# its public half to this repository's KEYS, and stores the secret key and
# its passphrase as the HELM_SIGNING_KEY and HELM_SIGNING_PASSPHRASE
# organization secrets, shared by every repository in REPOS. The same
# script lives in each of those repositories; run it from any one of them.
# The secret key only exists in a temporary GnuPG home, removed on exit,
# unless BACKUP names a file to write it and its passphrase to: keep that
# offline, since the secrets can't be read back. See docs/signing.md.
#
# To rotate, run it again: the new public key is appended to KEYS, so charts
# signed with the old one still verify. Then copy KEYS to the other
# repositories in REPOS, since they sign with the same key.
#
# Repository secrets of the same name override organization secrets, so the
# script deletes any it finds in REPOS.
#
# The key is RSA 4096 rather than ed25519: Helm 3, and the tools built on it
# such as Argo CD, verify with golang.org/x/crypto/openpgp, which has no
# EdDSA. It doesn't expire: Helm 4 checks expiry when it verifies, not when
# the chart was signed, so an expired key fails --verify for every chart it
# ever signed.
#
# Usage: [KEY_UID='name <email>'] [BACKUP=file] [ORG=org] [REPOS=a,b] hack/chart-signing-key.sh
# Needs gpg, openssl and gh, logged in with the admin:org scope
# (gh auth refresh -h github.com -s admin:org).
set -euo pipefail

org=${ORG:-hyperspike}
repos=${REPOS:-forge-operator,valkey-operator}
uid=${KEY_UID:-hyperspike Helm chart signing <dan@hyperspike.io>}
root=$(git rev-parse --show-toplevel)

if [ -n "${BACKUP:-}" ] && [ -e "$BACKUP" ]; then
	echo "$BACKUP exists: refusing to overwrite it." >&2
	exit 1
fi

# gpg-agent's socket lives in GNUPGHOME, and its path must stay short.
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT

passphrase=$(openssl rand -base64 32)
gpg() { command gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$passphrase"; }

gpg --quick-gen-key "$uid" rsa4096 sign never
fpr=$(gpg --list-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')

if [ -n "${BACKUP:-}" ]; then
	(umask 077; { gpg --armor --export-secret-keys "$fpr"; printf 'Passphrase: %s\n' "$passphrase"; } >"$BACKUP")
	echo "Wrote the secret key and its passphrase to $BACKUP: move it offline."
fi
gpg --armor --export-secret-keys "$fpr" |
	gh secret set HELM_SIGNING_KEY -o "$org" --visibility selected --repos "$repos"
printf '%s' "$passphrase" |
	gh secret set HELM_SIGNING_PASSPHRASE -o "$org" --visibility selected --repos "$repos"
gpg --armor --comment "${uid%% <*}, fingerprint $fpr" --export "$fpr" >>"$root/KEYS"

for repo in ${repos//,/ }; do
	for name in HELM_SIGNING_KEY HELM_SIGNING_PASSPHRASE; do
		if grep -qx "$name" <<<"$(gh secret list -R "$org/$repo" --json name -q '.[].name')"; then
			gh secret delete "$name" -R "$org/$repo"
			echo "Deleted $org/$repo's own $name, which would override the organization's."
		fi
	done
done

echo "Set $org's HELM_SIGNING_KEY and HELM_SIGNING_PASSPHRASE for $repos, and added the key to KEYS."
echo "Fingerprint: $fpr"
echo "Commit KEYS here and in the other repositories in $repos, and update the fingerprint in docs/signing.md."
