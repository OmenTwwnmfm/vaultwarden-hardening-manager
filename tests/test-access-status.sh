#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
source scripts/lib/access-status.sh
fail() { echo "FAIL $*" >&2; exit 1; }
passwd() { printf '%s %s\n' "$2" "$password_state"; }
access_profile_list() { printf '%s' "$fixture_profiles"; return "$profile_status"; }
access_sudo_list_rules() { return "$sudo_status"; }
access_user() { return 1; }
auth_mode_label() { printf '%s\n' "$1"; }
fixture_profiles=$'alice\tkey_password\n' profile_status=0 password_state=P sudo_status=0
output=$(access_status_user alice) || fail 'managed status'
[[ $output == *'受管：key_password'* && $output == *'有密码'* && $output == *'有sudo'* ]] || fail 'managed status fields'
output=$(access_status_user bob) || fail 'unmanaged status'
[[ $output == *'沿用系统配置'* ]] || fail 'unmanaged status missing'
profile_status=1
output=$(access_status_user alice) || fail 'corrupt profile status'
[[ $output == *'受管认证状态无法确认'* && $output != *'沿用系统配置'* ]] || fail 'corruption treated as unmanaged'
fixture_profiles='' profile_status=0 password_state=unknown sudo_status=2
output=$(access_status_user alice) || fail 'unknown status'
[[ $output == *'无法确认'* && $output == *'sudo无法确认'* && $output != *'有密码'* ]] || fail 'unknown status reported success'
echo 'PASS access-status'
