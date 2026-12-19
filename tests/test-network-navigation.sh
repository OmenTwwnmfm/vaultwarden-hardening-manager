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

echo 'PASS network-navigation'
