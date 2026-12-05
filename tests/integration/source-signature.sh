#!/usr/bin/env bash
set -Eeuo pipefail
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
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
ssh-keygen -q -t ed25519 -N '' -C fixture-trusted -f "$work/trusted"
ssh-keygen -q -t ed25519 -N '' -C fixture-untrusted -f "$work/untrusted"
printf 'fixture@example.invalid %s\n' "$(cat "$work/trusted.pub")" >"$work/allowed-signers"
git -c init.defaultBranch=main init -q "$work/repository"
UPD_ROOT="$work/repository"
git -C "$UPD_ROOT" config user.name 'VHM signature fixture'
git -C "$UPD_ROOT" config user.email fixture@example.invalid
git -C "$UPD_ROOT" config gpg.format ssh
git -C "$UPD_ROOT" config user.signingkey "$work/trusted"
git -C "$UPD_ROOT" config gpg.ssh.allowedSignersFile "$work/allowed-signers"
git -C "$UPD_ROOT" -c commit.gpgsign=false commit -q --allow-empty -m unsigned-fixture
unsigned_commit=$(git -C "$UPD_ROOT" rev-parse HEAD)
git -C "$UPD_ROOT" commit -q -S --allow-empty -m trusted-fixture
trusted_commit=$(git -C "$UPD_ROOT" rev-parse HEAD)
printf 'UPDATE_REQUIRE_SIGNED="1"\n' >"$VH_CONF"
UPD_TARGET=$trusted_commit
source_verify
echo 'PASS real trusted SSH commit signature accepted'
printf 'fixture@example.invalid %s\n' "$(cat "$work/untrusted.pub")" >"$work/allowed-signers"
if source_verify >/dev/null 2>&1; then
  echo 'FAIL signature accepted without trusted public key' >&2
  exit 1
fi
echo 'PASS real signature rejected without trusted public key'
printf 'fixture@example.invalid %s\n' "$(cat "$work/trusted.pub")" >"$work/allowed-signers"
git -C "$UPD_ROOT" -c user.signingkey="$work/untrusted" commit -q -S --allow-empty -m untrusted-fixture
UPD_TARGET=$(git -C "$UPD_ROOT" rev-parse HEAD)
if source_verify >/dev/null 2>&1; then
  echo 'FAIL untrusted signer accepted' >&2
  exit 1
fi
echo 'PASS real untrusted SSH signer rejected'
UPD_TARGET=$unsigned_commit
if source_verify >/dev/null 2>&1; then
  echo 'FAIL unsigned commit accepted' >&2
  exit 1
fi
echo 'PASS real unsigned commit rejected'
UPD_TARGET=$trusted_commit
source_verify
echo 'PASS trusted signature accepted after restoring public key'
