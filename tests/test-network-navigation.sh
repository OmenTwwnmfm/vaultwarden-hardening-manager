#!/usr/bin/env bash
# Console-only navigation: 0 escapes nested forms, typos retain fields, EOF ends
# input, and completed submenu actions do not return to the dashboard.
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

# shellcheck source=scripts/vh-panel.sh
source scripts/vh-panel.sh
# The sourced menu handlers reach these stubs through expect_status; ShellCheck
# does not follow the dynamically selected handler.
# shellcheck disable=SC2317,SC2329
port_allowed() { printf 'check\n' >>"$T/port-checks"; return 1; }
# shellcheck disable=SC2317,SC2329
fw_label() { echo fixture; }
expect_status "$VH_EXIT_MENU" wait_port_allowed 2200 <<'EOF'
q
typo
0
EOF
[[ $(wc -l <"$T/port-checks") == 1 ]] || fail 'invalid firewall acknowledgment left its input step'
expect_status "$VH_EXIT_INPUT_EOF" wait_port_allowed 2200 </dev/null
# shellcheck disable=SC2317,SC2329
port_allowed() { return 2; }
expect_status "$VH_EXIT_MENU" wait_port_allowed 2200 <<'EOF'
no
0
EOF

need_panel() { :; }
# shellcheck disable=SC2317,SC2329
panel_url() { echo https://127.0.0.1:10086; }
# shellcheck disable=SC2317,SC2329
panel_port_of() { echo 10086; }
ss() { return 0; }
# shellcheck disable=SC2317,SC2329
wait_port_allowed() { printf '%s\n' "$1" >"$T/panel-port"; }
expect_status "$VH_EXIT_MENU" change_port <<'EOF'

nope
80
10087
no
0
EOF
[[ $(<"$T/panel-port") == 10087 ]] || fail 'panel port lost valid input after a typo'
[[ $(grep -c '当前端口：' "$T/output") == 1 ]] || fail 'panel port restarted instead of retrying the active field'
expect_status "$VH_EXIT_MENU" change_port <<'EOF'
0
EOF
expect_status "$VH_EXIT_INPUT_EOF" change_port </dev/null

# shellcheck disable=SC2317,SC2329
reset_available() { echo 'entrance ips'; }
timeout() { printf '%s\n' "$*" >>"$T/reset-runs"; }
expect_status "$VH_EXIT_MENU" menu_loop reset_menu <<'EOF'
2
bad
ips
bad
0
EOF
[[ $(<"$T/reset-runs") == '60 1pctl reset ips' ]] || fail 'panel reset did not require and retain exact confirmation'
[[ $(grep -c '========== 1Panel 应急重置' "$T/output") == 2 ]] || fail 'panel reset returned after an action'

# shellcheck disable=SC2317,SC2329
panel_units() { echo 1panel.service; }
service_stub_active=1
systemctl() {
  [[ $service_stub_active == 1 ]] || return 0
  if [[ $1 == is-active ]]; then echo active; else printf '%s\n' "$*" >>"$T/service-runs"; fi
}
expect_status "$VH_EXIT_MENU" service_menu <<'EOF'
bad
3
no
yes
bad
0
EOF
[[ $(<"$T/service-runs") == 'restart 1panel.service' ]] || fail 'service confirmation typo executed or changed the selected action'
[[ $(grep -c '========== 1Panel 服务' "$T/output") == 2 ]] || fail 'panel service returned after an action'

# shellcheck source=scripts/vh-fail2ban.sh
source scripts/vh-fail2ban.sh
printf '[sshd]\nmaxretry = 5\n' >"$F2B_JAIL"
# shellcheck disable=SC2317,SC2329
sshd_get() { echo 22; }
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
service_stub_active=0
expect_status "$VH_EXIT_MENU" manage <<'EOF'

bad
192.0.2.1
2001:db8::1
0
EOF
[[ $(<"$T/unbanned") == $'192.0.2.1\n2001:db8::1' ]] || fail 'unban did not retain the current feature for a second IP'
expect_status "$VH_EXIT_INPUT_EOF" manage </dev/null

# shellcheck source=scripts/vh-firewall.sh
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

# shellcheck source=scripts/vh-system.sh
source scripts/vh-system.sh
au_status() { echo fixture; }
change_begin() { :; }
change_status() { :; }
au_write() { printf '%s\n' "$1" >>"$T/update-writes"; }
expect_status "$VH_EXIT_MENU" menu_loop auto_updates <<'EOF'
2
no
yes
wrong
0
EOF
[[ $(<"$T/update-writes") == 0 ]] || fail 'automatic update menu repeated or changed a confirmed action'
[[ $(grep -c '========== 自动安全更新' "$T/output") == 2 ]] || fail 'automatic update submenu returned after an action'
sysctl() {
  local entry
  for entry in "$@"; do printf '%s = 0\n' "$entry"; done
}
SYSCTL_FILE=$T/sysctl.conf
expect_status "$VH_EXIT_MENU" sysctl_menu <<'EOF'
bad
no
0
EOF
[[ ! -e $SYSCTL_FILE ]] || fail 'sysctl cancellation wrote configuration'

echo 'PASS network-navigation'
