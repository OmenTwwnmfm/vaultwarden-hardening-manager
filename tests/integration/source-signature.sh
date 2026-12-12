#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ ${VHM_SIGNATURE_INTEGRATION:-0} == 1 && $EUID == 0 ]] || exit 1
work=${1:-/var/lib/vhm-signature-integration}
export VHM_TEST_MODE=0
# shellcheck source=scripts/lib/trust.sh
source scripts/lib/trust.sh
vh_path_trusted "$work" target || exit 1
[[ ! -e $work ]] || exit 1
install -d -m 700 "$work"
export VH_CONF="$work/config" VH_LOG="$work/log" VH_LOCK="$work/lock"
export VH_STATE="$work/state" VH_CHANGES="$work/state/changes"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
# shellcheck source=scripts/vh-manager.sh
source scripts/vh-manager.sh
ssh-keygen -q -t ed25519 -N '' -C fixture-trusted -f "$work/trusted"
ssh-keygen -q -t ed25519 -N '' -C fixture-untrusted -f "$work/untrusted"
install -d -m 700 "$work/trust"
trust="$work/trust/allowed-signers"
restore_trust() { printf 'fixture@example.invalid %s\n' "$(cat "$work/trusted.pub")" >"$trust"; chmod 600 "$trust"; }
reject() {
  if source_verify >/dev/null 2>&1; then printf 'FAIL %s\n' "$*" >&2; exit 1; fi
  printf 'PASS %s\n' "$*"
}
restore_trust
git -c init.defaultBranch=main init -q "$work/repository"
UPD_ROOT="$work/repository"
git -C "$UPD_ROOT" config user.name 'VHM signature fixture'
git -C "$UPD_ROOT" config user.email fixture@example.invalid
git -C "$UPD_ROOT" config gpg.format ssh
git -C "$UPD_ROOT" config user.signingkey "$work/trusted"
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile "$trust"
printf '0.1.0\n' >"$UPD_ROOT/VERSION"
git -C "$UPD_ROOT" add VERSION
git -C "$UPD_ROOT" commit -q -S -m anchor-fixture
VH_SIGNED_UPDATE_ANCHOR=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" tag -s v0.1.0 -m anchor-fixture
printf '0.2.0\n' >"$UPD_ROOT/VERSION"
git -C "$UPD_ROOT" commit -q -S -am trusted-fixture
trusted_commit=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" tag -s v0.2.0 -m trusted-fixture
: >"$VH_CONF"
source_signatures_required || { echo 'FAIL signature requirement is not the default' >&2; exit 1; }
UPD_TARGET=$trusted_commit
source_verify
echo 'PASS real trusted SSH commit and exact release tag accepted by default'
mv "$trust" "$trust.saved"
reject 'missing trust file rejected'
mv "$trust.saved" "$trust"
chmod 644 "$trust"
reject 'readable trust file rejected'
chmod 600 "$trust"
chown 65534:65534 "$trust"
reject 'trust file owned by another user rejected'
chown 0:0 "$trust"
chmod 755 "$work/trust"
reject 'unsafe trust parent mode rejected'
chmod 700 "$work/trust"
chmod 770 "$work"
reject 'writable trust ancestor rejected'
chmod 700 "$work"
mv "$trust" "$trust.saved"
ln -s "$trust.saved" "$trust"
reject 'symlink trust file rejected'
rm "$trust"
mv "$trust.saved" "$trust"
ln -s "$work/trust" "$work/trust-link"
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile "$work/trust-link/allowed-signers"
reject 'symlink trust ancestor rejected'
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile trust-relative
reject 'relative trust path rejected'
cp "$trust" "$UPD_ROOT/allowed-signers"
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile "$UPD_ROOT/allowed-signers"
reject 'source tree trust copy rejected'
rm "$UPD_ROOT/allowed-signers"
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile "$trust"
printf 'fixture@example.invalid %s\n' "$(cat "$work/untrusted.pub")" >"$trust"
reject 'unknown trusted public key rejected'
restore_trust
git -C "$UPD_ROOT" tag -d v0.2.0 >/dev/null
reject 'missing release tag rejected'
git -C "$UPD_ROOT" tag v0.2.0 "$trusted_commit"
reject 'lightweight release tag rejected'
git -C "$UPD_ROOT" tag -d v0.2.0 >/dev/null
git -C "$UPD_ROOT" -c tag.gpgsign=false tag -a v0.2.0 "$trusted_commit" -m unsigned-tag
reject 'unsigned annotated release tag rejected'
git -C "$UPD_ROOT" tag -d v0.2.0 >/dev/null
git -C "$UPD_ROOT" tag -s v0.2.0 "$VH_SIGNED_UPDATE_ANCHOR" -m wrong-target
reject 'signed release tag pointing to another commit rejected'
git -C "$UPD_ROOT" tag -d v0.2.0 >/dev/null
git -C "$UPD_ROOT" -c user.signingkey="$work/untrusted" tag -s v0.2.0 "$trusted_commit" -m untrusted-tag
reject 'release tag from unknown signer rejected'
git -C "$UPD_ROOT" tag -d v0.2.0 >/dev/null
git -C "$UPD_ROOT" tag -s v0.2.0 "$trusted_commit" -m trusted-fixture
printf '0.3.0\n' >"$UPD_ROOT/VERSION"
git -C "$UPD_ROOT" -c commit.gpgsign=false commit -q -am unsigned-fixture
UPD_TARGET=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" tag -s v0.3.0 -m signed-tag-unsigned-commit
reject 'unsigned commit with signed release tag rejected'
if git -C "$UPD_ROOT" -c "gpg.ssh.allowedSignersFile=$trust" verify-commit "$UPD_TARGET" >/dev/null 2>&1; then
  echo 'FAIL main signature discipline command accepted unsigned commit' >&2
  exit 1
fi
echo 'PASS actual main signature discipline command rejects unsigned fixture'
printf '0.4.0\n' >"$UPD_ROOT/VERSION"
git -C "$UPD_ROOT" -c user.signingkey="$work/untrusted" commit -q -S -am untrusted-fixture
UPD_TARGET=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" tag -s v0.4.0 -m trusted-tag-unknown-commit
reject 'commit from unknown signer rejected'
git -C "$UPD_ROOT" switch -q --orphan disconnected
printf '0.5.0\n' >"$UPD_ROOT/VERSION"
git -C "$UPD_ROOT" add VERSION
git -C "$UPD_ROOT" commit -q -S -m unrelated-fixture
UPD_TARGET=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" tag -s v0.5.0 -m unrelated-fixture
reject 'signed release without required ancestor rejected'
UPD_TARGET=$trusted_commit
source_verify
echo 'PASS trusted release accepted after restoring trust and tag'
git -c init.defaultBranch=main init -q --bare "$work/remote.git"
git -C "$UPD_ROOT" push -q "$work/remote.git" "$trusted_commit:refs/heads/main" refs/tags/v0.1.0 refs/tags/v0.2.0
git -c init.defaultBranch=main init -q "$work/client"
git -C "$work/client" remote add origin "$work/remote.git"
git -C "$work/client" fetch -q --no-tags origin refs/tags/v0.1.0
git -C "$work/client" switch -q -c main FETCH_HEAD
git -C "$work/client" config gpg.ssh.allowedSignersFile "$trust"
source_root() { printf '%s\n' "$work/client"; }
source_origin_ok() { [[ $(git -C "$1" remote get-url origin) == "$work/remote.git" ]]; }
result=0
source_check || result=$?
[[ $result == "$VH_SOURCE_AVAILABLE" && $UPD_TARGET == "$trusted_commit" ]] || { echo 'FAIL signed release discovery' >&2; exit 1; }
[[ $(git -C "$UPD_ROOT" rev-parse HEAD) == "$VH_SIGNED_UPDATE_ANCHOR" ]] || exit 1
source_verify
echo 'PASS exact release tag fetched without changing installed source'
printf 'fixture@example.invalid %s\n' "$(cat "$work/untrusted.pub")" >"$trust"
if preview=$(offer_update <<<yes 2>&1); then echo 'FAIL untrusted release offered' >&2; exit 1; fi
[[ $preview != *'发现更新'* && $(git -C "$UPD_ROOT" rev-parse HEAD) == "$VH_SIGNED_UPDATE_ANCHOR" ]] || exit 1
restore_trust
echo 'PASS signature checked before showing release preview'
(
  confirm_yes() { printf 'fixture@example.invalid %s\n' "$(cat "$work/untrusted.pub")" >"$trust"; }
  if offer_update >/dev/null 2>&1; then echo 'FAIL trust change during confirmation accepted' >&2; exit 1; fi
  [[ $(git -C "$UPD_ROOT" rev-parse HEAD) == "$VH_SIGNED_UPDATE_ANCHOR" ]]
)
restore_trust
echo 'PASS trust change after preview rejected before applying'
offer_update <<<yes
[[ $(git -C "$UPD_ROOT" rev-parse HEAD) == "$trusted_commit" && $(cat "$UPD_ROOT/VERSION") == 0.2.0 ]] || exit 1
echo 'PASS real signed old to new release update after explicit confirmation'
