#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_LOG=/dev/null VH_MENU_MODE=1 VH_ASSUME_YES=0
export F2B_JAIL="$T/sshd.local" SSH_CONNECTION=''
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
expect_status() {
  local expected=$1 actual=0
  shift
  "$@" >"$T/output" 2>&1 || actual=$?
  [[ $actual == "$expected" ]] || { cat "$T/output" >&2; fail "$*: expected $expected, got $actual"; }
}
source scripts/vh-fail2ban.sh
printf '[sshd]\nmaxretry = 5\n' >"$F2B_JAIL"
# shellcheck disable=SC2317,SC2329
sshd_get() { echo 22; }
systemctl() { return 0; }
fail2ban-client() {
  [[ ${1:-} != set ]] || printf '%s\n' "$4" >>"$T/unbanned"
  return 0
}
expect_status "$VH_EXIT_MENU" setup <<'EOF'
4
tomorrow
10m
1d
999.0.0.1
192.0.2.1
no
0
EOF
grep -Fq '10m 内失败 4 次封禁 1d，白名单 192.0.2.1' "$T/output" || fail 'Fail2Ban setup lost previous accepted fields'
[[ $(<"$F2B_JAIL") == $'[sshd]\nmaxretry = 5' ]] || fail 'Fail2Ban cancellation modified configuration'
expect_status "$VH_EXIT_MENU" manage <<'EOF'

bad
192.0.2.1
2001:db8::1
0
EOF
[[ $(<"$T/unbanned") == $'192.0.2.1\n2001:db8::1' ]] || fail 'unban did not retain the current feature for a second IP'
expect_status "$VH_EXIT_INPUT_EOF" manage </dev/null
echo 'PASS f2b-navigation'
