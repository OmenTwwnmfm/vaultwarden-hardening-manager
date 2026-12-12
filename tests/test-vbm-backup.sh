#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT

export VH_LOG=/dev/null VH_STATE="$T/state" VH_CONF="$T/vhm.conf" \
  VBM_CONF="$T/vbm.conf" VBM_WORKER="$T/worker.sh" \
  VBM_RUNS="$T/runs" VBM_LOCK="$T/vbm.lock"
VW_DATA_DIR="$T/selected vaultwarden"
VBM_DATA_DIR="$T/different vbm data"
OTHER_DATA_DIR="$T/other vaultwarden"
mkdir -p "$VW_DATA_DIR" "$VBM_DATA_DIR" "$OTHER_DATA_DIR" "$VBM_RUNS" || exit 1
printf '{"signups_allowed": true}\n' >"$VW_DATA_DIR/config.json"

# Any accidental automatic vbm invocation records the call and fails.
cat >"$VBM_WORKER" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$VBM_RUNS/unexpected-worker-call"
exit 99
SH
chmod 700 "$VBM_WORKER"

# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
fail=0
if command -v flock >/dev/null 2>&1; then
  HAS_FLOCK=1
else
  # Git Bash has no Linux flock utility. The CI runner exercises a real held
  # advisory lock; locally, fail if production code attempts to access it.
  HAS_FLOCK=0
  flock() { fail 'vhm unexpectedly tried to acquire the vbm lock'; return 1; }
fi
selected_data=$VW_DATA_DIR
# The successful mutations below disable signups; rollback tests expect the original value.
expected_signups=false
restart_calls=0
fail_first_restart=0
load_instance() { VW_DATA_DIR=$selected_data; VW_CONTAINER=fixture; }
vw_restart_check() {
  restart_calls=$((restart_calls + 1))
  if ((fail_first_restart)) && ((restart_calls == 1)); then return 1; fi
  [[ $(vw_cfg signups_allowed) == "$expected_signups" ]]
}

fail() { printf 'FAIL vbm-backup: %s\n' "$*" >&2; fail=1; }

hold_vbm_lock() {
  printf 'vbm-lock-sentinel\n' >"$VBM_LOCK"
  exec 8<>"$VBM_LOCK"
  ((HAS_FLOCK == 0)) || flock -n 8
}

release_vbm_lock() { exec 8>&-; }

assert_no_worker_call() {
  [[ ! -e $VBM_RUNS/unexpected-worker-call ]] || fail "$1 自动调用了 vbm worker"
}

run_mutation() {
  local label=$1
  printf '{"signups_allowed": true}\n' >"$VW_DATA_DIR/config.json"
  rm -f -- "$VBM_RUNS/unexpected-worker-call"
  vw_apply "$label" $'signups_allowed\tfalse' >/dev/null || {
    fail "Vaultwarden 修改未完成：$label"
    return
  }
  [[ $(vw_cfg signups_allowed) == false ]] || fail "修改未写入 config.json：$label"
  assert_no_worker_call "$label"
}

# A mismatched vbm DATA_DIR is informational only. An active vbm lock must not
# block a Vaultwarden change, and vhm must leave the lock file untouched.
printf 'DATA_DIR=%q\nPRIMARY_TARGET=github\n' "$VBM_DATA_DIR" >"$VBM_CONF"
hold_vbm_lock || { echo 'FAIL 无法建立 vbm 锁测试夹具'; exit 1; }
run_mutation 'vbm 已安装且锁被占用时不自动备份'
[[ $(<"$VBM_LOCK") == vbm-lock-sentinel ]] || fail 'Vaultwarden 修改覆盖或截断了 vbm 锁文件'
release_vbm_lock

# Missing and partial vbm installations also must not prevent changes.
mv -- "$VBM_WORKER" "$T/worker.fixture"
rm -f -- "$VBM_CONF"
run_mutation '未安装 vbm 时不自动备份'
printf 'DATA_DIR=%q\n' "$VBM_DATA_DIR" >"$VBM_CONF"
run_mutation 'vbm 安装不完整时不自动备份'
mv -- "$T/worker.fixture" "$VBM_WORKER"
assert_no_worker_call '所有配置修改'
[[ $(vw_backup_reminder) == *'建议先前往 vbm 手动备份数据'* &&
   $(vw_backup_reminder) == *'vhm 不会自动备份'* ]] || fail '缺少清楚的手动备份提示'

# vbm's DATA_DIR must not select the vhm instance. A unique Vaultwarden mount
# is selected from Docker; multiple candidates remain ambiguous even if vbm
# happens to name one of their data directories.
# shellcheck disable=SC2329
docker() {
  if [[ $1 == ps ]]; then
    printf '%s\n' fixture-id
    [[ ${fixture_multiple:-0} == 1 ]] && printf '%s\n' other-id
    return 0
  elif [[ $1 == inspect ]]; then
    if [[ ${2:-} != -f ]]; then
      shift
      python3 - "$VW_DATA_DIR" "${OTHER_DATA_DIR:-$VW_DATA_DIR}" "$@" <<'PY'
import json, sys
selected, other, *containers = sys.argv[1:]
rows = []
for container in containers:
    primary = container in ("fixture-id", "fixture")
    rows.append({"Id": container, "Name": "/fixture-container" if primary else "/other-container",
        "Mounts": [{"Destination": "/data", "Source": selected if primary else other}],
        "Config": {"Image": "vaultwarden/server:alpine", "Env": []},
        "State": {"Status": "running", "Health": {"Status": "healthy"}}})
print(json.dumps(rows))
PY
      return
    fi
    [[ ${2:-} == -f ]] || return 0
    case ${3:-} in
      *'.Mounts'*)
        if [[ ${4:-} == fixture-id || ${4:-} == fixture ]]; then printf '%s\n' "$VW_DATA_DIR"; else printf '%s\n' "$OTHER_DATA_DIR"; fi
        ;;
      *'.Config.Image'*) printf 'vaultwarden/server:alpine\n' ;;
      *'.Name'*)
        if [[ ${4:-} == fixture-id ]]; then printf '/fixture-container\n'; else printf '/other-container\n'; fi
        ;;
      *'.State.Health.Status'*) printf 'healthy\n' ;;
    esac
  elif [[ $1 == restart || $1 == exec ]]; then
    return 0
  else
    return 1
  fi
}

printf 'DATA_DIR=%q\n' "$VBM_DATA_DIR" >"$VBM_CONF"
detect_instance >/dev/null || fail 'vhm 未从唯一 Docker 候选识别实例'
[[ $VW_CONTAINER == fixture-container && $VW_DATA_DIR -ef "$T/selected vaultwarden" ]] ||
  fail 'vhm 选择了 vbm DATA_DIR 而不是唯一 Docker 候选'
fixture_multiple=1
if detect_instance >/dev/null 2>&1; then fail 'vbm DATA_DIR 替多个 Docker 候选消除了实例歧义'; fi
unset fixture_multiple

# Rollback records remain bound to their original instance. A mismatch must
# leave both the saved config and record status untouched, without restarting.
rollback_source="$T/rollback source"
rollback_other="$T/rollback other"
mkdir -p "$rollback_source" "$rollback_other"
printf '{"signups_allowed": false}\n' >"$rollback_source/config.json"
printf '{"signups_allowed": true}\n' >"$rollback_other/config.json"
selected_data=$rollback_source
change_begin '跨实例回滚必须拒绝' vw || exit 1
change_track "$rollback_source/config.json" || exit 1
change_status applied || exit 1
restart_calls=0
selected_data=$rollback_other
if change_rollback "$CHG_ID" >/dev/null 2>&1; then fail '允许了其他实例对变更记录的回滚'; fi
[[ $(cat "$rollback_source/config.json") == '{"signups_allowed": false}' &&
   $(cat "$CHG_DIR/status") == applied && $restart_calls == 0 ]] ||
  fail '实例不匹配时改动了配置/记录，或重启了容器'

# Manual rollback must also work while vbm owns its own lock, and must not
# alter that lock. Successful rollback restores the original setting/status.
manual_data="$T/manual rollback"
mkdir -p "$manual_data"
printf '{"signups_allowed": true}\n' >"$manual_data/config.json"
selected_data=$manual_data
change_begin '手动回滚测试' vw || exit 1
change_track "$manual_data/config.json" || exit 1
printf '{"signups_allowed": false}\n' >"$manual_data/config.json"
change_status applied || exit 1
expected_signups=true
restart_calls=0
rm -f -- "$VBM_RUNS/unexpected-worker-call"
hold_vbm_lock || { echo 'FAIL 无法建立手动回滚锁测试夹具'; exit 1; }
change_rollback "$CHG_ID" >/dev/null || fail 'vbm 锁被占用时手动回滚失败'
[[ $(<"$VBM_LOCK") == vbm-lock-sentinel ]] || fail '手动回滚覆盖或截断了 vbm 锁文件'
release_vbm_lock
# change_rollback binds the selected instance locally, so read this fixture explicitly.
[[ $(VW_DATA_DIR="$manual_data" vw_cfg signups_allowed) == true ]] || fail '手动回滚没有恢复原配置'
[[ $(cat "$CHG_DIR/status") == rolled_back ]] || fail '手动回滚没有记录 rolled_back'
[[ $restart_calls == 1 ]] || fail '手动回滚没有恰好重启并检查一次 Vaultwarden'
assert_no_worker_call '手动回滚'

# If the post-change health check fails, vw_apply still restores the original
# config and restarts it; this recovery path must not rely on vbm's lock.
auto_data="$T/automatic rollback"
mkdir -p "$auto_data"
printf '{"signups_allowed": true}\n' >"$auto_data/config.json"
selected_data=$auto_data
expected_signups=true
restart_calls=0
fail_first_restart=1
hold_vbm_lock || { echo 'FAIL 无法建立自动回滚锁测试夹具'; exit 1; }
if vw_apply '健康检查失败后自动恢复' $'signups_allowed\tfalse' >/dev/null 2>&1; then
  fail 'Vaultwarden 健康检查失败时 vw_apply 返回成功'
fi
[[ $(<"$VBM_LOCK") == vbm-lock-sentinel ]] || fail '自动回滚覆盖或截断了 vbm 锁文件'
release_vbm_lock
fail_first_restart=0
[[ $(vw_cfg signups_allowed) == true && $(cat "$CHG_DIR/status") == rolled_back &&
   $restart_calls == 2 ]] || fail '健康检查失败后没有恢复旧配置、标记回滚并再次检查服务'
assert_no_worker_call '健康检查失败自动回滚'

# Exercise the actual DOMAIN confirmation/CLI path with a fixture common file,
# mocked Docker, and one yes response. This proves users see the reminder at
# the point where a Vaultwarden setting is changed.
domain_data="$T/domain data"
mkdir -p "$domain_data"
printf '{"signups_allowed": true}\n' >"$domain_data/config.json"
printf 'VW_DATA_DIR="%s"\nVW_CONTAINER=fixture\n' "$domain_data" >"$VH_CONF"
# The real CLI derives its common path from its own directory, so stage a copy
# there and let the fixture common source the real project's libraries.
mkdir -p "$T/domain-cli"
cp scripts/vh-vaultwarden.sh "$T/domain-cli/vh-vaultwarden.sh"
chmod 644 "$T/domain-cli/vh-vaultwarden.sh"
cat >"$T/domain-cli/vh-common.sh" <<'SH'
VH_DIR="$DOMAIN_TEST_REPO/scripts"
source "$VH_DIR/vh-common.sh"
need_root() { :; }
with_lock() { "$@"; }
SH
export DOMAIN_TEST_REPO="$PWD"
export -f docker
rm -f -- "$VBM_RUNS/unexpected-worker-call"
screen=$(printf 'https://vault.example.test\nyes\n' | bash "$T/domain-cli/vh-vaultwarden.sh" domain-set 2>&1) || {
  printf 'FAIL DOMAIN CLI 返回错误：\n%s\n' "$screen" >&2
  fail=1
}
[[ $screen == *'建议先前往 vbm 手动备份数据'* && $screen == *'vhm 不会自动备份'* ]] ||
  fail 'DOMAIN 修改确认没有显示手动 vbm 备份提醒'
[[ $(VW_DATA_DIR="$domain_data" vw_cfg domain) == 'https://vault.example.test' ]] ||
  fail 'DOMAIN CLI 没有应用用户确认的地址'
assert_no_worker_call 'DOMAIN 修改'

((fail == 0)) && echo 'PASS vbm-backup'
exit "$fail"
