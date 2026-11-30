#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export VH_LOG=/dev/null VH_STATE="$T/state" VBM_CONF="$T/vbm.conf" VBM_WORKER="$T/worker.sh" VBM_RUNS="$T/runs" VBM_LOCK="$T/vbm.lock"
VW_DATA_DIR="$T/selected vaultwarden"
export FIXTURE_BACKUP_DATA_DIR="$VW_DATA_DIR"
mkdir -p "$VW_DATA_DIR" "$T/other" "$VBM_RUNS" || exit 1
cat >"$VBM_WORKER" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$VBM_RUNS/calls"
(( ${FIXTURE_BACKUP_EXIT:-0} == 0 )) || exit "$FIXTURE_BACKUP_EXIT"
{
  printf '%s\n' STATUS=success "RUN_ID=$VW_RUN_ID" LOCAL_VERIFIED=true SERVICE_RESTORED=true
  printf 'DATA_DIR=%q\nBACKUP_TARGET=%q\nCONTAINER=fixture\nREMOTE_VERIFIED=%q\n' "$FIXTURE_BACKUP_DATA_DIR" "$1" "${FIXTURE_BACKUP_VERIFIED:-true}"
} >"$VBM_RUNS/$VW_RUN_ID.env"
SH
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
fail=0

for data_dir in '' 'relative/path' "$T/missing" "$T/other"; do
  printf 'BACKUP_TARGET=%q\nDATA_DIR=%q\nVW_DATA_DIR=%q\n' webdav "$data_dir" "$VW_DATA_DIR" >"$VBM_CONF"
  vbm_backup_before_change >/dev/null 2>&1 && { echo "FAIL 未拒绝无法确认的备份目录：$data_dir"; fail=1; }
done
printf 'BACKUP_TARGET=%q\nVW_DATA_DIR=%q\n' webdav "$VW_DATA_DIR" >"$VBM_CONF"
vbm_backup_before_change >/dev/null 2>&1 && { echo "FAIL 将 vhm 字段当成了 vbm 的 DATA_DIR"; fail=1; }
[[ ! -e $VBM_RUNS/calls ]] || { echo "FAIL 备份目录不匹配时启动了备份"; fail=1; }

docker() {
  if [[ $1 == ps ]]; then
    printf 'fixture-id\n'
  elif [[ $1 == inspect ]]; then
    case ${3:-} in
      *'.Mounts'*) printf '%s\n' "$FIXTURE_BACKUP_DATA_DIR" ;;
      *'.Config.Image'*) printf 'vaultwarden/server:alpine\n' ;;
      *'.Name'*) printf '/fixture-container\n' ;;
    esac
  else
    return 1
  fi
}
printf 'DATA_DIR=%q\nVW_DATA_DIR=%q\n' "$VW_DATA_DIR" "$T/other" >"$VBM_CONF"
detect_instance >/dev/null || { echo "FAIL 未使用 vbm 的 DATA_DIR 识别实例"; fail=1; }
[[ $VW_CONTAINER == fixture-container && $VW_DATA_DIR -ef $FIXTURE_BACKUP_DATA_DIR ]] || { echo "FAIL vbm 配置的数据目录没有匹配到唯一实例"; fail=1; }

printf 'PRIMARY_TARGET=%q\nBACKUP_TARGET=%q\nDATA_DIR=%q\nVW_DATA_DIR=%q\n' webdav github "$VW_DATA_DIR/." "$T/other" >"$VBM_CONF"
vbm_backup_before_change >/dev/null || { echo "FAIL 同一备份目录未通过校验"; fail=1; }
printf 'PRIMARY_TARGET=%q\nBACKUP_TARGET=%q\nDATA_DIR=%q\n' '' webdav "$VW_DATA_DIR" >"$VBM_CONF"
vbm_backup_before_change >/dev/null || { echo "FAIL 空主目标没有回落到 BACKUP_TARGET"; fail=1; }
printf 'DATA_DIR=%q\n' "$VW_DATA_DIR" >"$VBM_CONF"
vbm_backup_before_change >/dev/null || { echo "FAIL 缺省备份目标没有回落到 github"; fail=1; }
[[ $(cat "$VBM_RUNS/calls" 2>/dev/null) == $'webdav\nwebdav\ngithub' ]] || { echo "FAIL 没有按 vbm 的优先级选择备份目标"; fail=1; }

FIXTURE_BACKUP_DATA_DIR="$T/other" vbm_backup_before_change >/dev/null 2>&1 && { echo "FAIL 实际备份了其他实例也通过了校验"; fail=1; }
FIXTURE_BACKUP_VERIFIED=false vbm_backup_before_change >/dev/null 2>&1 && { echo "FAIL 远端备份核验失败也通过了校验"; fail=1; }
FIXTURE_BACKUP_EXIT=75 vbm_backup_before_change >/dev/null 2>&1 && { echo "FAIL 备份锁被占用也通过了校验"; fail=1; }

flock() {
  if [[ $# == 3 && $1 == -w && $2 == 30 && $3 == 8 ]]; then
    command flock -n 8
  else
    command flock "$@"
  fi
}

selected_data=$VW_DATA_DIR
load_instance() { VW_DATA_DIR=$selected_data VW_CONTAINER=fixture; }
vw_restart_check() {
  printf '%s\n' "$VW_DATA_DIR" >>"$T/restarts"
  if command flock -n "$VBM_LOCK" true; then
    echo "FAIL 重启 Vaultwarden 时未持有 vbm 锁"
    return 1
  fi
  [[ $(vw_cfg signups_allowed) == true ]]
}

config_file="$VW_DATA_DIR/config.json"
printf '{"signups_allowed": true}\n' >"$config_file"
change_begin "手动回滚测试" vw || exit 1
change_track "$config_file" || exit 1
printf '{"signups_allowed": false}\n' >"$config_file"
change_status applied || exit 1
{
  command flock -n 6 || exit 1
  change_rollback "$CHG_ID" >/dev/null 2>&1 && { echo "FAIL 备份进行时允许了手动回滚"; fail=1; }
} 6>"$VBM_LOCK"
[[ $(vw_cfg signups_allowed) == false && $(cat "$CHG_DIR/status") == applied ]] || { echo "FAIL 锁被占用时改动了配置或记录"; fail=1; }
selected_data="$T/other"
printf '{"signups_allowed": true}\n' >"$selected_data/config.json"
change_rollback "$CHG_ID" >/dev/null 2>&1 && { echo "FAIL 允许回滚其他 Vaultwarden 实例的记录"; fail=1; }
[[ $(vw_cfg signups_allowed) == false && $(cat "$CHG_DIR/status") == applied && ! -e $T/restarts ]] || { echo "FAIL 实例不匹配时修改了配置或记录，或重启了容器"; fail=1; }
command flock -n "$VBM_LOCK" true || { echo "FAIL 拒绝回滚后仍持有 vbm 锁"; fail=1; }
selected_data="$VW_DATA_DIR/."
mv -- "$config_file" "$T/previous-config" || exit 1
change_rollback "$CHG_ID" >/dev/null || { echo "FAIL 相同数据目录的手动回滚失败"; fail=1; }
[[ $(vw_cfg signups_allowed) == true && $(cat "$CHG_DIR/status") == rolled_back ]] || { echo "FAIL 手动回滚未恢复原设置"; fail=1; }
command flock -n "$VBM_LOCK" true || { echo "FAIL 手动回滚结束后仍持有 vbm 锁"; fail=1; }

(
  vw_apply "自动回滚测试" $'signups_allowed\tfalse' >/dev/null && exit 1
  [[ $(vw_cfg signups_allowed) == true && $(cat "$CHG_DIR/status") == rolled_back ]] || exit 1
  command flock -n "$VBM_LOCK" true || exit 1
  printf 'stderr remains open\n' >&2
) 2>"$T/diagnostics" || { echo "FAIL 自动回滚未复用并释放 vbm 锁"; fail=1; }
grep -Fxq 'stderr remains open' "$T/diagnostics" || { echo "FAIL 释放备份锁后标准错误被重定向"; fail=1; }

(
  # Keep the fixture independent of whether the test host has its own vbm command.
  command() {
    if [[ $# == 2 && $1 == -v && $2 == vbm ]]; then
      [[ ${fixture_vbm_command:-false} == true ]]
    else
      builtin command "$@"
    fi
  }
  confirm_yes() { return 1; }
  vw_restart_check() { printf '%s\n' "$VW_DATA_DIR" >>"$T/uninstalled-restarts"; }
  VBM_CONF="$T/absent.conf"
  VBM_WORKER="$T/absent-worker.sh"
  VBM_LOCK="$T/absent.lock"
  vbm_calls=$(cat "$VBM_RUNS/calls") || exit 1

  fixture_vbm_command=true
  if vbm_backup_before_change >/dev/null 2>&1; then echo "FAIL 只有 vbm 命令时跳过了备份"; exit 1; fi
  fixture_vbm_command=false
  ln -s -- "$T/missing" "$VBM_CONF" || exit 1
  if vbm_backup_before_change >/dev/null 2>&1; then echo "FAIL vbm 配置是失效链接时跳过了备份"; exit 1; fi
  rm -- "$VBM_CONF" || exit 1
  cp -- "$T/vbm.conf" "$VBM_CONF" || exit 1
  VBM_WORKER="$T/absent-worker.sh"
  if vw_apply "不完整安装测试" $'signups_allowed\tfalse' >/dev/null 2>&1; then echo "FAIL vbm 已配置但缺少脚本时继续了修改"; exit 1; fi
  [[ $(vw_cfg signups_allowed) == true && ! -e $T/uninstalled-restarts ]] || exit 1
  rm -- "$VBM_CONF" || exit 1

  vw_apply "未安装 vbm 测试" $'signups_allowed\tfalse' </dev/null >/dev/null || exit 1
  [[ $(vw_cfg signups_allowed) == false && $(cat "$CHG_DIR/status") == applied &&
    $(cat "$T/uninstalled-restarts") == "$VW_DATA_DIR" && $(cat "$VBM_RUNS/calls") == "$vbm_calls" && ! -e $VBM_LOCK ]]
) || { echo "FAIL vbm 未安装时没有直接跳过备份并记录变更"; fail=1; }

((fail == 0)) && echo "PASS vbm-backup"
exit "$fail"
