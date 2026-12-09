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
    env-failure)
      [[ ${3:-} != *'.Config.Env'* ]] || return 124 ;;
    exec-timeout)
      if [[ $1 == inspect ]]; then echo running; return 0; fi
      return 124 ;;
  esac
  if [[ $1 == ps ]]; then
    printf '%s\n' recreated
  elif [[ $1 == inspect ]]; then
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
probe_mode=env-failure
show_status >"$test_dir/screen" 2>&1 && fail 'failed environment probe reported successful status'
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'failed status retried fields individually'
[[ $(<"$test_dir/screen") == *'失败或超时'* ]] || fail 'failed status gave no useful error'
source scripts/vh-checkup.sh
: >"$test_dir/calls"
output=$(check_vw 2>&1)
[[ $output == *'查询失败或超时，无法判断 Vaultwarden 设置'* && $output != *'后台 /admin'* ]] || fail 'failed checkup reported defaults'
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'failed checkup retried fields individually'
probe_mode=timeout
: >"$test_dir/calls"
vw_health_wait && fail 'failed health inspection accepted'
[[ $(wc -l <"$test_dir/calls") == 1 ]] || fail 'failed health inspection retried until deadline'
probe_mode=exec-timeout
: >"$test_dir/calls"
vw_health_wait && fail 'timed out health command accepted'
[[ $(wc -l <"$test_dir/calls") == 2 ]] || fail 'timed out health command retried until deadline'
echo 'PASS vw-probes'
