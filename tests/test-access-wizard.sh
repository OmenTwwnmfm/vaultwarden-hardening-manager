#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
fixture_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture_dir"' EXIT
export VH_LOG=/dev/null VH_STATE="$fixture_dir/state" VH_CONF="$fixture_dir/config"
source scripts/vh-access.sh
fail() { echo "FAIL $*" >&2; exit 1; }
access_active() { [[ ${active:-0} == 1 ]]; }
access_status_summary() { :; }
access_admin_choose_user() { printf 'alice\n'; }
access_set_user() { [[ $1 == alice ]]; }
access_profile_get() { [[ -n ${fixture_profile:-} ]] && printf '%s\n' "$fixture_profile"; }
access_profile_list() { return "${profile_status:-0}"; }
access_setup() { printf '%s\n' "$*" >"$fixture_dir/setup"; }
access_su_setup() { printf '%s\n' "$*" >"$fixture_dir/su"; }
for fixture_profile in '' key_password_totp key_totp key_password key; do
  rm -f "$fixture_dir/setup"
  access_admin_wizard <<<$'\n\nyes' >"$fixture_dir/output" 2>&1 || fail 'default wizard failed'
  [[ $(cat "$fixture_dir/setup") == "alice ${fixture_profile:-key_password_totp} root_totp" ]] || fail "default not preserved: $fixture_profile"
  for step in 1 2 3 4; do
    grep -Fq "$step/4" "$fixture_dir/output" || fail "missing wizard step $step"
  done
done
rm -f "$fixture_dir/setup"
access_admin_wizard <<<$'1\n2\nno' >"$fixture_dir/output" 2>&1 || fail 'cancel should return normally'
[[ ! -e $fixture_dir/setup ]] || fail 'cancel applied migration'
access_admin_wizard </dev/null >"$fixture_dir/output" 2>&1 || fail 'EOF should return normally'
[[ ! -e $fixture_dir/setup ]] || fail 'EOF applied migration'
access_admin_wizard <<<$'1\n4' >"$fixture_dir/output" 2>&1 || fail 'advanced su dispatch'
[[ $(cat "$fixture_dir/su") == alice && ! -e $fixture_dir/setup ]] || fail 'advanced su granted sudo'
profile_status=1
access_admin_wizard <<<$'1\n1\nyes' >"$fixture_dir/output" 2>&1 && fail 'corrupt profile state started migration'
[[ ! -e $fixture_dir/setup ]] || fail 'corrupt profile state reached setup'
grep -Fq '受管 SSH 状态无法确认' "$fixture_dir/output" || fail 'missing corrupt-state guidance'
profile_status=0
VH_CHANGES="$fixture_dir/changes"
record="$VH_CHANGES/20261218-120000-1"
mkdir -p "$record"
access_admin_setting() { printf '20261218-120000-1\n'; }
active=1
printf 'pending\n' >"$record/status"
printf 'login\n' >"$record/access-phase"
access_admin_wizard </dev/null >"$fixture_dir/output" 2>&1 && fail 'pending migration reentered'
grep -Fq '不能重入或跳过新连接验证' "$fixture_dir/output" || fail 'missing pending guidance'
printf 'confirmed\n' >"$record/status"
access_admin_wizard </dev/null >"$fixture_dir/output" 2>&1 || fail 'existing migration guidance'
[[ ! -e $fixture_dir/setup ]] || fail 'existing migration reapplied'
grep -Fq '先在 [26] 回滚' "$fixture_dir/output" || fail 'missing mode-change guidance'
echo 'PASS access-wizard'
