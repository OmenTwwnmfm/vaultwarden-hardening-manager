#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
fixture_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture_dir"' EXIT
export VH_LOG=/dev/null VH_STATE="$fixture_dir/state" VH_CONF="$fixture_dir/config" VH_LOCK="$fixture_dir/lock"
source scripts/vh-access.sh
fail() { echo "FAIL $*" >&2; exit 1; }
trace="$fixture_dir/trace"
ACCESS_STATE="$fixture_dir/access.conf" PAM_ACCESS_SUDO="$fixture_dir/helper" SUDOERS_ACCESS="$fixture_dir/sudoers"
ACCESS_SECRETS_DIR="$fixture_dir/secrets"
access_context() { ACCESS_USER=$1; return 0; }
access_safe_path() { [[ $1 == "$fixture_dir/"* ]]; }
access_password_terminal() { return 0; }
# shellcheck disable=SC2329
access_profile_get() { return 1; }
access_profile_list() { return 0; }
access_profile_state() { printf '%s/profiles.json\n' "$fixture_dir"; }
access_user() { return 1; }
access_single_user() { return 1; }
access_active() { return 1; }
confirm_yes() { [[ ${VH_ASSUME_YES:-1} == 0 ]] || fail 'confirmation bypass'; [[ ${answer:-yes} == yes ]]; }
change_begin() { CHG_ID=objects; CHG_DIR="$fixture_dir/record"; mkdir -p "$CHG_DIR"; printf 'begin\n' >>"$trace"; }
change_status() { printf '%s\n' "$1" >"$CHG_DIR/status"; }
change_track() { printf '%s\n' "$1" >"$fixture_dir/tracked"; cp "$1" "$fixture_dir/backup"; }
change_rollback() { cp "$fixture_dir/backup" "$(cat "$fixture_dir/tracked")"; change_status rolled_back; }
passwd() {
  printf '%s\n' "$*" >>"$trace"
  if [[ $1 == -S ]]; then printf '%s %s 2026-12-18 0 99999 7 -1\n' "$2" "${password_status:-P}"; fi
  [[ ${password_failure:-0} == 0 ]]
}
: >"$trace"
answer=no
access_password_change alice </dev/null >/dev/null 2>&1 || true
[[ ! -s $trace ]] || fail 'password mutation before confirmation'
answer=yes
access_password_change alice >"$fixture_dir/output" 2>&1 || fail 'native password change'
grep -Fxq alice "$trace" && grep -Fxq -- '-S alice' "$trace" && [[ -f $fixture_dir/record/irreversible ]] || fail 'password status or irreversible record missing'
password_status=L
access_password_change alice >"$fixture_dir/output" 2>&1 && fail 'unexpected password status reported success'
password_status=P password_failure=1
access_password_change alice >"$fixture_dir/output" 2>&1 && fail 'passwd failure reported success'
password_failure=0
access_profile_get() { printf 'key_password\n'; }
# shellcheck disable=SC2329
access_profile_list() { printf 'alice\tkey_password\n'; }
: >"$trace"
access_password_change alice lock >/dev/null 2>&1 && fail 'locked password-dependent SSH profile'
[[ ! -s $trace ]] || fail 'profile lock refusal reached passwd'
# shellcheck disable=SC2329
access_profile_list() { return 1; }
access_password_change alice lock >/dev/null 2>&1 && fail 'corrupt profiles allowed password lock'
[[ ! -s $trace ]] || fail 'corrupt profile refusal reached passwd'
access_profile_list() { printf 'bob\tkey\n'; }
password_status=L
access_password_change alice lock >"$fixture_dir/output" 2>&1 || fail 'unmanaged user with valid profiles could not be locked'
grep -Fxq -- '-l alice' "$trace" || fail 'unmanaged user lock missing'
password_status=P
: >"$trace"
: >"$ACCESS_STATE"
# shellcheck disable=SC2329
access_user() { printf 'alice\n'; }
access_admin_sudo_mode() { printf 'root_totp\n'; }
access_admin_sudo_secret() { printf '%s/root/sudo-totp\n' "$ACCESS_SECRETS_DIR"; }
access_password_change root lock >/dev/null 2>&1 && fail 'rootpw lock allowed'
[[ ! -s $trace ]] || fail 'root lock refusal reached passwd'
rm -f "$ACCESS_STATE"
access_user() { return 1; }

KEY_USER=alice KEY_FILE_MODE=600 ROOT_KEYS="$fixture_dir/authorized_keys"
printf 'fixture-first\nfixture-second\n' >"$ROOT_KEYS"
load_keys() { KEY_LINE=(1 2); KEY_FP=(SHA256:first SHA256:second); KEY_DESC=(first second); }
read_default_choice() { printf '2\n'; }
session_fp() { printf 'SHA256:second\n'; }
access_write() {
  local fixture_temp
  fixture_temp=$(mktemp "$1.XXXXXX") || return 1
  cat >"$fixture_temp" && mv -f -- "$fixture_temp" "$1"
}
unset SSH_CONNECTION
: >"$trace"
del_key >/dev/null 2>&1 && fail 'deleted current session key'
[[ ! -s $trace ]] || fail 'current-key refusal started a change'
load_keys() { KEY_LINE=(1); KEY_FP=(SHA256:first); KEY_DESC=(first); }
del_key >/dev/null 2>&1 && fail 'deleted sole key'
load_keys() { KEY_LINE=(1 2); KEY_FP=(SHA256:first SHA256:second); KEY_DESC=(first second); }
session_fp() { return 0; }
ssh_login_user() { printf '%s\n' "$KEY_USER"; }
del_key >/dev/null 2>&1 && fail 'deleted SSH login key after sudo removed SSH_CONNECTION'
[[ ! -s $trace ]] || fail 'missing-connection refusal started a change'
ssh_login_user() { return 1; }
del_key >/dev/null 2>&1 || fail 'ordinary-user key deletion'
[[ $(cat "$ROOT_KEYS") == fixture-first ]] || fail 'deleted wrong key'
change_rollback objects >/dev/null || fail 'key restore'
[[ $(cat "$ROOT_KEYS") == $'fixture-first\nfixture-second' ]] || fail 'key snapshot not restored'
for KEY_USER in root alice; do
  load_keys() { KEY_LINE=(1); KEY_FP=(SHA256:first); KEY_DESC=(first); }
  del_key >/dev/null 2>&1 && fail "sole-key guard missing for $KEY_USER"
  load_keys() { KEY_LINE=(1 2); KEY_FP=(SHA256:first SHA256:second); KEY_DESC=(first second); }
  session_fp() { printf 'SHA256:second\n'; }
  del_key >/dev/null 2>&1 && fail "current-key guard missing for $KEY_USER"
done
load_keys() { KEY_LINE=(1); KEY_FP=(SHA256:first); KEY_DESC=(first); }
ssh-keygen() { printf '256 SHA256:third fixture (ED25519)\n'; }
read_user_input() { printf -v "$2" '%s' 'ssh-ed25519 fixture-third'; }
KEY_USER=alice
add_key >"$fixture_dir/output" 2>&1 || fail 'ordinary-user key addition'
grep -Fxq 'ssh-ed25519 fixture-third' "$ROOT_KEYS" || fail 'key addition missing'

read_choice() { printf '%s\n' "$totp_choice"; }
ga_show_qr() { printf 'qr %s\n' "$1" >>"$trace"; }
secret="$fixture_dir/totp"
printf 'fixture-seed\n12345678\n' >"$secret"
for purpose in ssh sudo legacy; do
  : >"$trace"
  totp_choice=1 answer=no
  access_totp_object alice "$secret" "$purpose" >/dev/null 2>&1 || true
  [[ ! -s $trace ]] || fail "$purpose QR bypassed confirmation"
  answer=yes
  access_totp_object alice "$secret" "$purpose" >/dev/null 2>&1 || fail "$purpose QR dispatch"
  grep -Fxq "qr $secret" "$trace" || fail "$purpose wrong secret"
  totp_choice=3
  access_totp_object alice "$secret" "$purpose" >"$fixture_dir/output" 2>&1 || fail "$purpose recovery codes"
  grep -Fxq 12345678 "$fixture_dir/output" || fail "$purpose recovery code missing"
  totp_choice=4
  access_totp_object alice "$secret" "$purpose" >/dev/null 2>&1 && fail "$purpose dependency disable permitted"
done
GUARD_SECONDS=300
time_synced() { return 0; }
ga_install() { return 0; }
ga_bind_new() {
  printf 'new-fixture-seed\n' >"$GA_FILE.vhm-new" || return 1
  printf '%s\n' "$GA_FILE.vhm-new"
}
install() {
  if [[ $1 == -d ]]; then mkdir -p -- "${@: -1}"; else cp -- "${@: -2:1}" "${@: -1}"; fi
}
guard_start() { change_status pending; printf 'guard\n' >>"$trace"; }
guard_abort() { change_rollback objects; }
guard_confirm() { change_status confirmed; }
cur_ports() { printf '2222\n'; }
server_ip() { printf '127.0.0.1\n'; }
guard_wait_confirm() {
  [[ $(cat "$secret") == new-fixture-seed ]] || fail 'verified before seed replacement'
  printf 'fresh-ssh\n' >>"$trace"
  [[ ${verification_failure:-0} == 0 ]]
}
access_active() { [[ ${totp_admin:-0} == 1 ]]; }
access_user() { printf 'alice\n'; }
access_admin_check() { return 0; }
access_admin_legacy_state() { return 1; }
access_admin_ssh_mode() { printf 'key_password_totp\n'; }
access_wait_verify() {
  [[ $* == 'final admin' && $(cat "$CHG_DIR/access-kind") == admin ]] || fail 'wrong administrator rebind verification'
  printf 'fresh-admin\n' >>"$trace"
  [[ ${verification_failure:-0} == 0 ]]
}
for purpose in ssh sudo legacy; do
  for verification_failure in 0 1; do
    : >"$trace"
    printf 'old-fixture-seed\n' >"$secret"
    result=0
    access_totp_rebind alice "$secret" "$purpose" >"$fixture_dir/output" 2>&1 || result=$?
    grep -Fxq fresh-ssh "$trace" || fail "$purpose omitted fresh-session gate"
    if [[ $verification_failure == 0 ]]; then
      [[ $result == 0 && $(cat "$secret") == new-fixture-seed && $(cat "$CHG_DIR/status") == confirmed ]] || fail "$purpose rebind confirmation"
    else
      [[ $result != 0 && $(cat "$secret") == old-fixture-seed && $(cat "$CHG_DIR/status") == rolled_back ]] || fail "$purpose rebind rollback"
    fi
  done
done
verification_failure=0 totp_admin=1
: >"$trace"
access_totp_rebind alice "$secret" sudo >"$fixture_dir/output" 2>&1 || fail 'administrator sudo rebind'
grep -Fxq fresh-admin "$trace" || fail 'administrator rebind omitted direct elevation verification'
(
  access_profile_list() { return 1; }
  access_status_summary() { :; }
  access_choose_user() { fail 'corrupt state reached user selection'; }
  read_choice() { fail 'corrupt state reached object selection'; }
  if access_keys_menu >"$fixture_dir/output" 2>&1; then fail 'corrupt state entered key menu'; fi
  if access_totp_menu >"$fixture_dir/output" 2>&1; then fail 'corrupt state entered TOTP menu'; fi
) || exit 1
echo 'PASS access-objects'
