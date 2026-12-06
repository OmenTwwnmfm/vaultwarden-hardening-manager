#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ ${VHM_SYSTEMD_INTEGRATION:-0} == 1 && $EUID == 0 && -d /run/systemd/system ]] || {
  echo 'Systemd integration requires VHM_SYSTEMD_INTEGRATION=1, root and a running systemd host' >&2
  exit 1
}
integration_phase=${1:-runtime}
work=${2:-/var/lib/vhm-systemd-integration}
export VHM_TEST_MODE=0
# shellcheck source=scripts/lib/trust.sh
source scripts/lib/trust.sh
vh_path_trusted "$work" target || {
  printf 'Untrusted integration directory or ancestor: %s\n' "$work" >&2
  exit 1
}
case $integration_phase in
  runtime|prepare-reboot)
    [[ ! -e $work ]] || { echo 'Integration directory already exists' >&2; exit 1; }
    install -d -m 700 "$work"
    printf '%s\n' "$integration_phase" >"$work/integration-marker"
    ;;
  verify-reboot) [[ $(cat "$work/integration-marker") == prepare-reboot ]] || exit 1 ;;
  *) exit 1 ;;
esac
export VH_CONF="$work/config" VH_LOG="$work/log" VH_LOCK="$work/lock"
export VH_STATE="$work/state literal\$percent%" VH_CHANGES="$work/state literal\$percent%/changes"
export GUARD_BOOT_UNIT="/etc/systemd/system/vhm-integration-${work##*/}.service"
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
GUARD_SECONDS=4
cleanup() {
  local record unit
  for record in "$VH_CHANGES"/*; do
    [[ -d $record ]] || continue
    unit="vhm-guard-${record##*/}"
    vh_systemctl stop "$unit.timer" "$unit.service" >/dev/null 2>&1 || true
    vh_systemctl reset-failed "$unit.service" >/dev/null 2>&1 || true
  done
  vh_systemctl disable --now "${GUARD_BOOT_UNIT##*/}" >/dev/null 2>&1 || true
  rm -f -- "$GUARD_BOOT_UNIT"
  vh_systemctl daemon-reload
}
begin_fixture() {
  local name=$1
  printf 'original\n' >"$work/$name"
  change_begin "systemd integration $name"
  change_track "$work/$name"
  guard_start
  printf 'changed\n' >"$work/$name"
}
assert_value() {
  [[ $(cat "$1") == "$2" ]] || { echo "FAIL $1" >&2; exit 1; }
}
assert_service_success() {
  local service_result
  service_result=$(vh_systemctl show "$1" -p Result -p ExecMainStatus) || return 1
  printf '%s\n' "$service_result"
  grep -Fxq 'Result=success' <<<"$service_result" &&
    grep -Fxq 'ExecMainStatus=0' <<<"$service_result"
}
if [[ $integration_phase == runtime ]]; then
  trap cleanup EXIT
  begin_fixture timeout
  deadline=$((SECONDS + 20))
  while [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < deadline)); do sleep 1; done
  assert_value "$CHG_DIR/status" rolled_back
  assert_value "$work/timeout" original
  echo 'PASS real systemd timeout rollback'
  begin_fixture confirmed
  change_claim_confirmed "$CHG_ID"
  vh_systemctl start "vhm-guard-$CHG_ID.service"
  guard_confirm
  assert_value "$CHG_DIR/status" confirmed
  assert_value "$work/confirmed" changed
  bash "$VH_DIR/vh-changes.sh" rollback "$CHG_ID"
  assert_value "$work/confirmed" original
  echo 'PASS real systemd confirmation and manual rollback'
  begin_fixture cancelled
  guard_abort
  assert_value "$work/cancelled" original
  echo 'PASS real systemd cancellation'
  GUARD_SECONDS=3600
  begin_fixture boot
  guard_stop
  vh_systemctl start "${GUARD_BOOT_UNIT##*/}"
  assert_service_success "${GUARD_BOOT_UNIT##*/}"
  assert_value "$work/boot" original
  assert_value "$CHG_DIR/status" rolled_back
  echo 'PASS real boot service and escaped environment paths'
elif [[ $integration_phase == prepare-reboot ]]; then
  GUARD_SECONDS=3600
  begin_fixture unconfirmed-reboot
  printf '%s\n' "$CHG_ID" >"$work/unconfirmed-id"
  begin_fixture confirmed-reboot
  guard_confirm
  printf '%s\n' "$CHG_ID" >"$work/confirmed-id"
  cat /proc/sys/kernel/random/boot_id >"$work/before-boot-id"
  echo 'READY real reboot fixtures'
else
  [[ $(cat /proc/sys/kernel/random/boot_id) != "$(cat "$work/before-boot-id")" ]] || { echo 'Host has not rebooted' >&2; exit 1; }
  trap cleanup EXIT
  assert_value "$work/unconfirmed-reboot" original
  assert_value "$VH_CHANGES/$(cat "$work/unconfirmed-id")/status" rolled_back
  assert_value "$work/confirmed-reboot" changed
  assert_value "$VH_CHANGES/$(cat "$work/confirmed-id")/status" confirmed
  echo 'PASS real reboot fixture states'
  echo 'Checking boot rollback service result (command timeout: 60s)'
  assert_service_success "${GUARD_BOOT_UNIT##*/}" || { echo 'FAIL boot rollback service result' >&2; exit 1; }
  echo 'PASS real reboot unconfirmed rollback and confirmed retention'
fi
