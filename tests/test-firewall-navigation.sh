#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_LOG=/dev/null VH_MENU_MODE=1 VH_ASSUME_YES=0 SSH_CONNECTION=''
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
expect_status() {
  local expected=$1 actual=0
  shift
  "$@" >"$T/output" 2>&1 || actual=$?
  [[ $actual == "$expected" ]] || { cat "$T/output" >&2; fail "$*: expected $expected, got $actual"; }
}
source scripts/vh-firewall.sh
# shellcheck disable=SC2317,SC2329
backend() { echo iptables; }
show_rules() { :; }
# shellcheck disable=SC2317,SC2329
change_begin() { CHG_DIR=$T; CHG_ID=fixture; }
# shellcheck disable=SC2317,SC2329
change_status() { :; }
ipt_add() { printf '%s\n' "$*" >>"$T/rule-adds"; }
expect_status "$VH_EXIT_MENU" menu <<'EOF'
1
deny
udp
wrong
0053
invalid
192.0.2.8/24
top
1
test rule
no
yes
0
EOF
grep -Fq 'ipv4 deny udp 53 192.0.2.0/24 1' "$T/rule-adds" || fail 'firewall add lost valid fields after a typo'
[[ $(wc -l <"$T/rule-adds") == 1 ]] || fail 'firewall action repeated without a new selection'
expect_status "$VH_EXIT_MENU" menu <<'EOF'
1
deny
0
EOF
expect_status "$VH_EXIT_INPUT_EOF" menu <<'EOF'
1
deny
EOF
[[ $(wc -l <"$T/rule-adds") == 1 ]] || fail 'firewall cancellation or EOF added a rule'
load_iptables_rules() {
  R_ID=(12345678901234567 12345678901234568)
  R_FAMILY=(ipv4 ipv4) R_RAW=(first second) R_POS=(1 2)
}
fw_describe() { printf '%s\n' "$1"; }
expect_status "$VH_EXIT_MENU" delete_rule iptables <<'EOF'

wrong
02
no
0
EOF
grep -Fq '确认删除第 2 条规则' "$T/output" || fail 'firewall deletion returned on blank input or lost selected index'
backend() { echo nftables; }
expect_status "$VH_EXIT_MENU" menu <<'EOF'
wrong
3
wrong
0
EOF
[[ $(grep -c '========== 防火墙' "$T/output") == 2 ]] || fail 'nftables refresh did not stay in its menu'
echo 'PASS firewall-navigation'
