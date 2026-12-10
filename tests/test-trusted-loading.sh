#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
cp -R scripts "$test_dir/scripts"
cp VERSION "$test_dir/VERSION"
chmod -R go-w "$test_dir"
export VHM_TEST_MODE=1 VH_LOG=/dev/null VH_STATE="$test_dir/state" VH_CONF="$test_dir/config"
fail() { echo "FAIL $*" >&2; exit 1; }
reject() {
  if bash "$test_dir/scripts/vh-changes.sh" list >"$test_dir/output" 2>&1; then
    fail "$1 accepted"
  fi
  [[ ! -e $test_dir/executed ]] || fail "$1 executed untrusted content"
}
bash "$test_dir/scripts/vh-changes.sh" list >/dev/null || fail 'trusted entry rejected'
bash "$test_dir/scripts/vh-ssh.sh" status >"$test_dir/ssh-status" 2>&1 || { cat "$test_dir/ssh-status"; fail 'split SSH entry rejected'; }
if ((EUID == 0)); then
  chown 65534:65534 "$test_dir/scripts/lib/base.sh"
  reject 'foreign owned module'
  chown 0:0 "$test_dir/scripts/lib/base.sh"
  bash "$test_dir/scripts/vh-changes.sh" list >/dev/null || fail 'restored root owned module rejected'
fi
printf '\nprintf executed >"%s/executed"\n' "$test_dir" >>"$test_dir/scripts/lib/base.sh"
chmod g+w "$test_dir/scripts/lib/base.sh"
reject 'group writable module'
chmod g-w "$test_dir/scripts/lib/base.sh"
mv "$test_dir/scripts/lib/base.sh" "$test_dir/base.sh"
ln -s "$test_dir/base.sh" "$test_dir/scripts/lib/base.sh"
reject 'symlink module'
rm "$test_dir/scripts/lib/base.sh"
mv "$test_dir/base.sh" "$test_dir/scripts/lib/base.sh"
cp scripts/lib/base.sh "$test_dir/scripts/lib/base.sh"
printf '\nprintf executed >"%s/executed"\n' "$test_dir" >>"$test_dir/scripts/lib/ssh-console-auth.sh"
chmod g+w "$test_dir/scripts/lib/ssh-console-auth.sh"
reject 'group writable SSH console module'
chmod g-w "$test_dir/scripts/lib/ssh-console-auth.sh"
mv "$test_dir/scripts/lib/ssh-console-auth.sh" "$test_dir/ssh-console-auth.sh"
ln -s "$test_dir/ssh-console-auth.sh" "$test_dir/scripts/lib/ssh-console-auth.sh"
reject 'symlink SSH console module'
rm "$test_dir/scripts/lib/ssh-console-auth.sh"
cp scripts/lib/ssh-console-auth.sh "$test_dir/scripts/lib/ssh-console-auth.sh"
bash "$test_dir/scripts/vh-ssh.sh" status >/dev/null || fail 'restored SSH console modules rejected'
printf '\nprintf executed >"%s/executed"\n' "$test_dir" >>"$test_dir/scripts/vh-common.sh"
chmod o+w "$test_dir/scripts/vh-common.sh"
reject 'writable common entry'
chmod o-w "$test_dir/scripts/vh-common.sh"
mv "$test_dir/scripts/vh-common.sh" "$test_dir/common.sh"
ln -s "$test_dir/common.sh" "$test_dir/scripts/vh-common.sh"
reject 'symlink common entry'
rm "$test_dir/scripts/vh-common.sh"
cp scripts/vh-common.sh "$test_dir/scripts/vh-common.sh"
printf 'original\n' >"$test_dir/pam"
if VHM_TEST_MODE=0 PAM_SSHD="$test_dir/pam" bash scripts/vh-changes.sh list >"$test_dir/output" 2>&1; then
  fail 'production temporary PAM override accepted'
fi
[[ $(cat "$test_dir/pam") == original ]] || fail 'PAM fixture modified'
if env -i PATH="$PATH" PAM_SSHD="$test_dir/pam" bash -c 'source scripts/lib/trust.sh; vh_validate_environment' >"$test_dir/output" 2>&1; then
  fail 'production validator accepted temporary PAM override'
fi
grep -Fq 'PAM_SSHD' "$test_dir/output" || fail 'production rejection did not identify PAM path'
for target in "$test_dir/../escape" "$test_dir/link/pam" relative; do
  [[ $target != "$test_dir/link/pam" ]] || ln -s "$test_dir" "$test_dir/link"
  if env -i PATH="$PATH" PAM_SSHD="$target" bash -c 'source scripts/lib/trust.sh; vh_validate_environment' >/dev/null 2>&1; then
    fail 'noncanonical environment path accepted'
  fi
done
env -i PATH="$PATH" VH_STATE=/var/lib/vhm-trust-fixture VH_LOG=/var/log/vaultwarden-hardening.log \
  bash -c 'source scripts/lib/trust.sh; vh_prepare_environment_paths; [[ $VH_LOG == "$VH_STATE/manager.log" ]] && vh_validate_environment' ||
  fail 'legacy default log path did not migrate into the trusted state directory'
env -i PATH="$PATH" bash -c 'source scripts/lib/trust.sh; vh_prepare_environment_paths; [[ $VH_STATE == /var/lib/vaultwarden-hardening && $VH_LOG == "$VH_STATE/manager.log" ]] && vh_validate_environment' ||
  fail 'default log path was not initialized before environment validation'
echo 'PASS trusted-loading'
