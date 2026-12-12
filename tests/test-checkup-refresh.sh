#!/usr/bin/env bash
# shellcheck disable=SC2329
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export VHM_TEST_MODE=1 VH_LOG=/dev/null
source scripts/vh-checkup.sh
fail() { printf 'FAIL checkup refresh: %s\n' "$*" >&2; exit 1; }
calls=()
check_ssh() { calls+=(ssh); }
check_f2b() { calls+=(fail2ban); }
check_system() { calls+=(system); }
check_vw() { calls+=(vaultwarden); chk bad admin fixture '' vw-admin 'updated admin'; }
FIX_IDS=(ssh-x11 fail2ban sysctl vw-signups vw-admin vw-domain)
FIX_LABELS=(ssh fail2ban system signups admin domain)
N_OK=7 N_WARN=8 N_BAD=9
refresh_checkup_actions vw-signups
[[ ${calls[*]} == vaultwarden ]] || fail 'unrelated stages reran'
[[ ${FIX_IDS[*]} == 'ssh-x11 fail2ban sysctl vw-admin' && ${FIX_LABELS[*]} == 'ssh fail2ban system updated admin' ]] || fail 'unrelated actions lost or order changed'
[[ $N_OK == 7 && $N_WARN == 8 && $N_BAD == 9 ]] || fail 'report counts changed'
refresh_checkup_actions fail2ban
[[ ${calls[*]} == 'vaultwarden fail2ban' && ${FIX_IDS[*]} == 'ssh-x11 sysctl vw-admin' ]] || fail 'resolved finding retained'
check_ssh() { return 1; }
if refresh_checkup_actions ssh-x11 >/dev/null 2>&1; then fail 'failed refresh accepted'; fi
[[ ${FIX_IDS[*]} == 'ssh-x11 sysctl vw-admin' ]] || fail 'failed refresh lost findings'
if refresh_checkup_actions unknown; then fail 'unknown action accepted'; fi
echo 'PASS checkup-refresh'
