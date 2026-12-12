#!/usr/bin/env bash
# shellcheck disable=SC2329
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null VH_CONF="$test_dir/config"
source scripts/vh-checkup.sh
fail() { printf 'FAIL checkup-parallel: %s\n' "$*" >&2; exit 1; }
probe_stage() {
  sleep 0.05
  chk warn "$1" 'fixture' '' "fix-$1" "repair $1"
}
check_ports() { probe_stage ports; }
check_docker() { probe_stage docker; }
check_ssh() { probe_stage ssh; }
check_f2b() { probe_stage fail2ban; }
check_system() { probe_stage system; }
check_panel() { probe_stage panel; }
check_vw() { probe_stage vaultwarden; }
VHM_CHECKUP_SERIAL=1 full_checkup >"$test_dir/serial"
serial_ids=("${FIX_IDS[@]}") serial_labels=("${FIX_LABELS[@]}")
[[ $N_WARN == 7 && $N_BAD == 0 && $N_OK == 0 ]] || fail 'serial counts'
VHM_CHECKUP_SERIAL=0 full_checkup >"$test_dir/parallel"
diff -u "$test_dir/serial" "$test_dir/parallel" || fail 'output order changed'
[[ $N_WARN == 7 && $N_BAD == 0 && $N_OK == 0 ]] || fail 'parallel counts'
[[ ${FIX_IDS[*]} == "${serial_ids[*]}" && ${FIX_LABELS[*]} == "${serial_labels[*]}" ]] || fail 'repair items changed'
nproc() { echo 1; }
check_ports() { printf '%s\n' "$BASHPID" >"$test_dir/worker-pid"; probe_stage ports; }
full_checkup >"$test_dir/automatic"
diff -u "$test_dir/serial" "$test_dir/automatic" || fail 'single CPU automatic output changed'
[[ $(<"$test_dir/worker-pid") == "$BASHPID" ]] || fail 'single CPU used parallel workers'
nproc() { echo 2; }
full_checkup >"$test_dir/automatic"
diff -u "$test_dir/parallel" "$test_dir/automatic" || fail 'multiple CPU automatic output changed'
[[ $(<"$test_dir/worker-pid") != "$BASHPID" ]] || fail 'multiple CPUs did not use parallel workers'
check_docker() { return 3; }
if VHM_CHECKUP_SERIAL=0 full_checkup >"$test_dir/failed" 2>&1; then
  fail 'worker failure reported success'
fi
[[ $(<"$test_dir/failed") != *'体检完成'* ]] || fail 'incomplete results reported complete'
check_docker() { exit 3; }
if VHM_CHECKUP_SERIAL=0 full_checkup >"$test_dir/failed" 2>&1; then
  fail 'worker exit reported success'
fi
printf 'PASS checkup-parallel\n'
