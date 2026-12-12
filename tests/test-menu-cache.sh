#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'cleanup_auto_update; rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null
source scripts/vh-manager.sh
fail() { printf 'FAIL menu cache: %s\n' "$*" >&2; exit 1; }
status_args() {
  echo queried >>"$test_dir/status"
  printf 'fixture\nline two\n'
}
refresh_menu_status
refresh_menu_status
[[ $(wc -l <"$test_dir/status") == 1 && ${MENU_STATUS_LINES[1]} == 'line two' ]] || fail 'render cache did not persist in parent shell'
invalidate_menu_status
refresh_menu_status
[[ $(wc -l <"$test_dir/status") == 2 ]] || fail 'mutation did not invalidate status'
MENU_STATUS_AT=$((SECONDS - 8))
refresh_menu_status
[[ $(wc -l <"$test_dir/status") == 3 ]] || fail 'expired status was retained'
update_mode() { echo notify; }
source_check() {
  printf '%s\n' "$*" >"$test_dir/budget"
  while [[ ! -e $test_dir/release ]]; do sleep 0.05; done
  UPD_ROOT=fixture UPD_BEFORE=before UPD_TARGET=after
  return "$VH_SOURCE_AVAILABLE"
}
auto_update_pending() {
  [[ $UPD_ROOT == fixture && $UPD_BEFORE == before && $UPD_TARGET == after ]] || fail 'lost background result'
  echo offered >>"$test_dir/offered"
}
unset VHM_AUTO_UPDATE_CHECKED
start_auto_update
[[ -n $AUTO_UPDATE_PID && ! -e $test_dir/offered ]] || fail 'startup blocked on update'
finish_auto_update
[[ ! -e $test_dir/offered ]] || fail 'unfinished update prompted'
touch "$test_dir/release"
wait "$AUTO_UPDATE_PID"
finish_auto_update
[[ $(<"$test_dir/budget") == 3 && $(<"$test_dir/offered") == offered ]] || fail 'ready update was not offered with short budget'
start_auto_update
[[ -z $AUTO_UPDATE_PID ]] || fail 'startup check repeated'
echo 'PASS menu-cache'
