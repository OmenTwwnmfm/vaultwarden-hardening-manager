#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null
source scripts/vh-common.sh
fail() { printf 'FAIL ssh snapshot: %s\n' "$*" >&2; exit 1; }
export SSHD_BIN="$test_dir/sshd" SSH_CALLS="$test_dir/calls" SSH_FIXTURE="$test_dir/value"
export SSH_CONNECTION='192.0.2.10 12345 192.0.2.20 2222'
printf 'no\n' >"$SSH_FIXTURE"
cat >"$SSHD_BIN" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SSH_CALLS"
case ${3:-} in
  user=root,*) printf 'PermitRootLogin %s\n' "$(cat "$SSH_FIXTURE")" ;;
  user=admin,*) printf 'PermitRootLogin yes\n' ;;
  *) exit 1 ;;
esac
printf 'Port 2222\nAuthenticationMethods publickey,keyboard-interactive:pam\nX11Forwarding no\n'
SH
chmod +x "$SSHD_BIN"
access_user() { echo admin; }
_ssh_login_identity() { printf 'identity\n' >>"$test_dir/identity"; echo admin; }
ssh_pam_auth_file() { echo "$test_dir/pam"; }
printf 'auth required pam_google_authenticator.so\n@include common-auth\n' >"$test_dir/pam"
read_screen() {
  local SSH_READ_SNAPSHOT=0
  local -A SSH_READ_DATA=()
  ssh_status_snapshot
  printf 'nullok\n' >"$test_dir/pam"
  local iteration
  for ((iteration = 0; iteration < 3; iteration++)); do
    [[ $(sshd_get port) == 2222 ]] || fail 'lost display configuration'
    [[ $(sshd_eff_for root) == *'permitrootlogin no'* ]] || fail 'mixed root and admin contexts'
    [[ $(ssh_x11_value admin) == no ]] || fail 'lost strict login context'
    [[ $(ssh_auth_mode) == key_password_totp ]] || fail 'PAM changed within one snapshot'
    tfa_enabled || fail 'lost TOTP state'
    [[ $(ssh_login_user) == admin ]] || fail 'lost login identity'
  done
}
read_screen
[[ $(wc -l <"$SSH_CALLS") == 3 ]] || fail 'repeated sshd queries'
[[ $(wc -l <"$test_dir/identity") == 1 ]] || fail 'repeated identity discovery'
printf 'yes\n' >"$SSH_FIXTURE"
[[ $(sshd_eff_for root) == *'permitrootlogin yes'* ]] || fail 'snapshot escaped read operation'
tfa_pam_on && fail 'PAM snapshot escaped read operation'
[[ $(wc -l <"$SSH_CALLS") == 4 ]] || fail 'fresh strict check did not run'
echo 'PASS ssh-snapshot'
