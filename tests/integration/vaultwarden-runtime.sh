#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ ${VHM_VW_INTEGRATION:-0} == 1 && $EUID == 0 ]] || exit 1
work=${1:-/var/lib/vhm-vw-integration}
export VHM_TEST_MODE=0
# shellcheck source=scripts/lib/trust.sh
source scripts/lib/trust.sh
vh_path_trusted "$work" target || exit 1
[[ ! -e $work ]] || exit 1
install -d -m 700 "$work"
install -d -m 755 "$work/data"
container="vhm-integration-${work##*/}"
image=${VHM_VW_TEST_IMAGE:-vaultwarden/server:1.37.5-alpine}
export VH_CONF="$work/config" VH_LOG="$work/log" VH_LOCK="$work/lock"
export VH_STATE="$work/state" VH_CHANGES="$work/state/changes"
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
cleanup() { vh_docker stop --timeout 10 "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
vh_docker run -d --name "$container" --network none --memory 192m \
  --health-interval 2s --health-start-period 1s \
  --mount "type=bind,source=$work/data,target=/data" "$image" >/dev/null
VW_CONTAINER=$container VW_DATA_DIR="$work/data"
printf 'VW_CONTAINER="%s"\nVW_DATA_DIR="%s"\n' "$VW_CONTAINER" "$VW_DATA_DIR" >"$VH_CONF"
chmod 600 "$VH_CONF"
vw_health_wait
load_instance
[[ $VW_CONTAINER == "$container" && $VW_DATA_DIR == "$work/data" ]]
echo 'PASS real Docker instance detection and health'
vw_apply 'integration signups disabled' $'signups_allowed\tfalse'
record=$CHG_ID
[[ $(vw_cfg signups_allowed) == false && $(stat -c %a "$work/data/config.json") == 600 ]]
change_rollback "$record"
[[ ! -e $work/data/config.json ]]
echo 'PASS real Vaultwarden configuration restart and rollback'
vw_domain_set 'https://integration.example.test/vault'
record=$CHG_ID
[[ $(vw_cfg domain) == https://integration.example.test/vault ]]
change_rollback "$record"
echo 'PASS real Vaultwarden domain change and rollback'
before_mode=$(stat -c %a "$work/data")
change_begin 'integration data permissions' vw-permissions
vw_permissions_apply "$CHG_DIR"
vw_restart_check
change_status applied
[[ $(stat -c %a "$work/data") == 700 ]]
change_rollback "$CHG_ID"
[[ $(stat -c %a "$work/data") == "$before_mode" ]]
echo 'PASS real Vaultwarden permission change and rollback'
