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
echo 'PASS system-navigation'
