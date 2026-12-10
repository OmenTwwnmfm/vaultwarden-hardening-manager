#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null VH_CONF="$test_dir/config"
source scripts/vh-manager.sh
fail() { printf 'FAIL startup: %s\n' "$*" >&2; exit 1; }
stat() {
  printf 'stat\n' >>"$test_dir/stat-calls"
  command stat "$@"
}
vh_paths_trusted file "$VH_DIR"/*.sh "$VH_DIR"/lib/*.sh || fail 'trusted module batch refused'
[[ $(wc -l <"$test_dir/stat-calls") == 1 ]] || fail 'module batch spawned repeated metadata checks'
mkdir "$test_dir/modules"
printf 'fixture\n' >"$test_dir/modules/first"
printf 'fixture\n' >"$test_dir/modules/second"
chmod 600 "$test_dir/modules/first" "$test_dir/modules/second"
vh_paths_trusted file "$test_dir/modules/first" "$test_dir/modules/second" || fail 'trusted batch refused'
chmod g+w "$test_dir/modules/second"
vh_paths_trusted file "$test_dir/modules/first" "$test_dir/modules/second" && fail 'writable second module accepted'
chmod g-w "$test_dir/modules/second"
ln -s "$test_dir/modules/first" "$test_dir/modules/link"
vh_paths_trusted file "$test_dir/modules/first" "$test_dir/modules/link" && fail 'symlink module accepted'
mkdir "$test_dir/ancestor"
chmod 777 "$test_dir/ancestor"
vh_path_trusted "$test_dir/ancestor/missing/file" target && fail 'writable ancestor of absent target accepted'
unset -f stat
ssh_login_user() { echo root; }
sshd_view() {
  printf 'probe\n' >>"$test_dir/ssh-calls"
  printf 'port %s\npasswordauthentication no\npubkeyauthentication yes\nauthenticationmethods %s\n' "$fixture_port" "$fixture_methods"
}
sshd_get() { fail 'status repeated full SSH query'; }
tfa_pam_on() { return 1; }
tfa_pam_nullok() { return 1; }
systemctl() { return 1; }
panel_installed() { return 1; }
load_instance() { return 1; }
fw_label() { echo fixture; }
fixture_port=2222
fixture_methods=any
screen=$(status_args)
[[ $screen == *'SSH 端口：2222 · 密码登录：关 · 密钥登录：开'* ]] || fail 'SSH status changed meaning'
fixture_port=3333
screen=$(status_args)
[[ $screen == *'SSH 端口：3333'* && $(wc -l <"$test_dir/ssh-calls") == 2 ]] || fail 'later status retained old SSH state'
tfa_pam_on() { return 0; }
for fixture_methods in 'publickey,password publickey,keyboard-interactive:pam' 'publickey,keyboard-interactive:pam publickey,password'; do
  screen=$(status_args)
  [[ $screen == *'2FA：已启用'* ]] || fail 'status ignored a later authentication chain'
done
fixture_methods=publickey,password
screen=$(status_args)
[[ $screen == *'2FA：未启用'* ]] || fail 'status reported TOTP without an interactive authentication chain'
VH_LOG="$test_dir/new-state/manager.log"
_log_file INFO 'secure log directory fixture'
[[ -d $test_dir/new-state && $(stat -c '%a' "$test_dir/new-state") == 700 ]] || fail 'new log directory was not private'
[[ -f $VH_LOG && $(stat -c '%a' "$VH_LOG") == 600 ]] || fail 'new log file was not private'
chmod 644 "$VH_LOG"
_log_file INFO 'tightened existing log fixture'
[[ $(stat -c '%a' "$VH_LOG") == 600 ]] || fail 'existing log file permissions were not tightened'
update_mode() { echo notify; }
source_check() { printf '%s\n' "$*" >"$test_dir/update-budget"; return 1; }
sleep() { fail 'startup delayed after failed update'; }
auto_update_source >/dev/null 2>&1
[[ $(<"$test_dir/update-budget") == 3 ]] || fail 'startup fetch did not use short budget'
update_source >/dev/null 2>&1 || true
[[ $(<"$test_dir/update-budget") == '' ]] || fail 'manual update inherited startup budget'
echo 'PASS startup'
