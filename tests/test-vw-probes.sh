#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null VH_CONF="$test_dir/config"
source scripts/vh-vaultwarden.sh
fail() { printf 'FAIL vw-probes: %s\n' "$*" >&2; exit 1; }
mkdir "$test_dir/data"
VW_CONTAINER=fixture VW_DATA_DIR="$test_dir/data"
printf 'VW_CONTAINER="fixture"\nVW_DATA_DIR="%s"\n' "$VW_DATA_DIR" >"$VH_CONF"
probe_mode=normal
docker() {
  printf '%s\n' "$*" >>"$test_dir/calls"
  case $probe_mode in
    timeout) return 124 ;;
    missing)
      if [[ $1 == inspect && ${*: -1} == fixture ]]; then return 1; fi ;;
    invalid-json)
      if [[ $1 == inspect ]]; then echo '{}'; return 0; fi ;;
    exec-timeout)
      if [[ $1 == inspect ]]; then echo running; return 0; fi
      return 124 ;;
  esac
  if [[ $1 == ps ]]; then
    [[ $* == *--no-trunc* ]] || fail 'discovery requested truncated container IDs'
    printf '%s\n' recreated
  elif [[ $1 == inspect ]]; then
    if [[ ${2:-} != -f ]]; then
      python3 - "${*: -1}" "$test_dir/data" <<'PY'
import json, sys
container, source = sys.argv[1:]
print(json.dumps([{"Id": container, "Name": "/" + container,
    "Mounts": [{"Destination": "/data", "Source": source}],
    "Config": {"Image": "vaultwarden/server:alpine", "Env": [
        "DOMAIN=https://vault.example.test/Case", "SIGNUPS_ALLOWED=false"]},
    "State": {"Status": "running", "Health": {"Status": "healthy"}}}]))
PY
      return
    fi
    case ${3:-} in
      *'.Config.Env'*) printf 'DOMAIN=https://vault.example.test/Case\nSIGNUPS_ALLOWED=false\n' ;;
      *'.Mounts'*) printf '%s\n' "$test_dir/data" ;;
      *'.Config.Image'*) printf 'vaultwarden/server:alpine\n' ;;
      *'.Name'*) printf '/recreated\n' ;;
      *'.State.'*) printf 'healthy\n' ;;
    esac
  fi
}
load_instance || fail 'configured instance rejected'
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'configured instance inspected repeatedly'
: >"$test_dir/calls"
probe_mode=timeout
load_instance >/dev/null 2>&1 && fail 'timed out instance inspection accepted'
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'timeout triggered another Docker enumeration'
: >"$test_dir/calls"
probe_mode=missing
load_instance || fail 'recreated instance not rediscovered'
[[ $VW_CONTAINER == recreated ]] || fail 'stale container name retained'
probe_mode=normal
: >"$test_dir/calls"
check_snapshot() {
  local VW_ENV_SNAPSHOT VW_ENV_SNAPSHOT_CONTAINER
  vw_env_snapshot || fail 'environment snapshot rejected'
  [[ $(vw_eff domain DOMAIN '') == https://vault.example.test/Case ]] || fail 'snapshot changed DOMAIN'
  [[ $(vw_eff signups_allowed SIGNUPS_ALLOWED true) == false ]] || fail 'snapshot ignored setting'
  [[ $(vw_src signups_allowed SIGNUPS_ALLOWED) == 环境变量 ]] || fail 'snapshot ignored source'
}
check_snapshot
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'environment queried for every setting'
[[ ! ${VW_ENV_SNAPSHOT+x} && ! ${VW_ENV_SNAPSHOT_CONTAINER+x} ]] || fail 'snapshot leaked across status calls'
check_snapshot
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'later status used stale environment'
: >"$test_dir/calls"
probe_mode=invalid-json
(show_status) >"$test_dir/screen" 2>&1 && fail 'invalid inspection reported successful status'
[[ $(wc -l <"$test_dir/calls") == 3 ]] || fail 'invalid inspection did not stop after rediscovery'
[[ $(<"$test_dir/screen") == *'未能确定 Vaultwarden 实例'* ]] || fail 'failed status gave no useful error'
source scripts/vh-checkup.sh
: >"$test_dir/calls"
output=$(check_vw 2>&1)
[[ $output == *'未识别'* && $output != *'后台 /admin'* ]] || fail 'failed checkup reported defaults'
[[ $(wc -l <"$test_dir/calls") == 3 ]] || fail 'failed checkup did not stop after rediscovery'
probe_mode=normal
: >"$test_dir/calls"
printf '{"admin_token":"","signups_allowed":false,"domain":null}\n' >"$VW_DATA_DIR/config.json"
read_combined() {
  local VW_READ_SNAPSHOT=1 VW_CFG_READY=0
  local -A VW_INSPECT_DATA=() VW_CFG_DATA=()
  local VW_ENV_SNAPSHOT VW_ENV_SNAPSHOT_CONTAINER
  load_instance || fail 'read context rejected configured instance'
  vw_env_snapshot || fail 'combined snapshot failed'
  [[ $(vw_cfg admin_token) == '' ]] || fail 'empty string was lost'
  vw_cfg_has admin_token || fail 'empty string treated as missing'
  vw_cfg_has domain && fail 'null treated as configured'
  vw_cfg_has missing && fail 'missing key treated as configured'
  [[ $(vw_eff signups_allowed SIGNUPS_ALLOWED true) == false ]] || fail 'boolean changed'
  [[ $(vw_eff domain DOMAIN '') == https://vault.example.test/Case ]] || fail 'null blocked environment'
}
read_combined
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'read operation repeated full inspection'
read_combined
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'later operation kept stale inspection'
probe_mode=timeout
: >"$test_dir/calls"
vw_health_wait && fail 'failed health inspection accepted'
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'failed health inspection retried until deadline'
probe_mode=exec-timeout
: >"$test_dir/calls"
vw_health_wait && fail 'timed out health command accepted'
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'timed out health command retried until deadline'
echo 'PASS vw-probes'
