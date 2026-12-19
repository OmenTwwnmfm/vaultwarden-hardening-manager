#!/usr/bin/env bash
# 交互菜单：顶部状态面板 + 分类菜单，只负责分发到各功能脚本
set -Euo pipefail
VH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
vh_entry_path="$VH_DIR/vh-common.sh"
[[ -f $vh_entry_path && ! -L $vh_entry_path ]] || exit 1
while :; do
  read -r vh_owner vh_mode < <(stat -c '%u %a' -- "$vh_entry_path")
  [[ ! -L $vh_entry_path && ( $vh_owner == 0 || ( ${VHM_TEST_MODE:-0} == 1 && $vh_owner == "$EUID" ) ) ]] && (( (8#$vh_mode & 8#022) == 0 )) || exit 1
  [[ $vh_entry_path != / && ${VHM_TEST_MODE:-0} != 1 ]] || break
  vh_entry_path=$(dirname -- "$vh_entry_path")
done
# shellcheck source=scripts/vh-common.sh
source "$VH_DIR/vh-common.sh"

MENU_STATUS_AT=-10
MENU_STATUS_LINES=()
AUTO_UPDATE_PID=''
AUTO_UPDATE_DIR=''

invalidate_menu_status() { MENU_STATUS_AT=-10; }

refresh_menu_status() {
  local screen
  if ((SECONDS - MENU_STATUS_AT < 8 && ${#MENU_STATUS_LINES[@]})); then return 0; fi
  screen=$(status_args) || return 1
  mapfile -t MENU_STATUS_LINES <<<"$screen"
  MENU_STATUS_AT=$SECONDS
}

cleanup_auto_update() {
  if [[ -n $AUTO_UPDATE_PID ]]; then
    kill "$AUTO_UPDATE_PID" 2>/dev/null || true
    wait "$AUTO_UPDATE_PID" 2>/dev/null || true
    AUTO_UPDATE_PID=''
  fi
  if [[ -n $AUTO_UPDATE_DIR ]]; then
    rm -rf -- "$AUTO_UPDATE_DIR"
    AUTO_UPDATE_DIR=''
  fi
}

start_auto_update() {
  [[ ${VHM_AUTO_UPDATE_CHECKED:-0} != 1 ]] || return 0
  export VHM_AUTO_UPDATE_CHECKED=1
  [[ $(update_mode) != off ]] || return 0
  AUTO_UPDATE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/vhm-update.XXXXXX") || return 1
  (
    local result=0
    source_check 3 >"$AUTO_UPDATE_DIR/output" 2>&1 || result=$?
    printf '%s\0' "${UPD_ROOT:-}" "${UPD_BEFORE:-}" "${UPD_TARGET:-}" >"$AUTO_UPDATE_DIR/pending"
    printf '%s\n' "$result" >"$AUTO_UPDATE_DIR/done"
  ) &
  AUTO_UPDATE_PID=$!
}

finish_auto_update() {
  [[ -n $AUTO_UPDATE_DIR && -f $AUTO_UPDATE_DIR/done ]] || return 0
  local result pending=()
  result=$(<"$AUTO_UPDATE_DIR/done")
  wait "$AUTO_UPDATE_PID" 2>/dev/null || true
  AUTO_UPDATE_PID=''
  mapfile -d '' -t pending <"$AUTO_UPDATE_DIR/pending"
  cat "$AUTO_UPDATE_DIR/output"
  cleanup_auto_update
  [[ $result == "$VH_SOURCE_AVAILABLE" && ${#pending[@]} == 3 ]] || return 0
  UPD_ROOT=${pending[0]} UPD_BEFORE=${pending[1]} UPD_TARGET=${pending[2]}
  auto_update_pending
}

finish_menu_action() {
  local rc=$1
  case $rc in
    "$VH_EXIT_MENU") return 0 ;;
    "$VH_EXIT_INPUT_EOF") exit 0 ;;
  esac
  ((rc == 0 || rc == 1)) || log_warn "操作结束（退出码 $rc）"
  pause || {
    local pause_rc=$?
    [[ $pause_rc == "$VH_EXIT_MENU" ]] && return 0
    [[ $pause_rc == "$VH_EXIT_INPUT_EOF" ]] && exit 0
    return "$pause_rc"
  }
}

run() {
  local rc=0
  VH_MENU_MODE=1 bash "$VH_DIR/$1" "${@:2}" || rc=$?
  case "$1:${2:-}" in
    vh-ssh.sh:status | vh-ssh.sh:logins | vh-panel.sh:status | vh-vaultwarden.sh:status | vh-vaultwarden.sh:users | vh-diagnose.sh:) : ;;
    *) invalidate_menu_status ;;
  esac
  finish_menu_action "$rc"
}

run_manager_action() {
  local rc=0
  "$@" || rc=$?
  invalidate_menu_status
  finish_menu_action "$rc"
}

first_setup_apply() {
  install -d -m 700 "$VH_STATE" "$VH_CHANGES" || { log_err "无法初始化变更记录目录"; return 1; }
  if [[ -f "$VH_CONF" ]]; then
    log_info "已存在 $VH_CONF，将重新识别 Vaultwarden 实例"
  else
    install -m 600 -o root -g root "$VH_DIR/hardening.conf.example" "$VH_CONF" || { log_err "无法生成 $VH_CONF"; return 1; }
    log_ok "已生成 $VH_CONF"
  fi
  bash "$VH_DIR/vh-launcher.sh" deps || true
  vh_legacy_cleanup
  VW_DATA_DIR="" VW_CONTAINER=""
  if detect_instance "$(conf_get VW_DATA_DIR || true)"; then
    if ! kv_set "$VH_CONF" VW_DATA_DIR "$VW_DATA_DIR" || ! kv_set "$VH_CONF" VW_CONTAINER "$VW_CONTAINER"; then
      log_err "无法保存 Vaultwarden 实例到 $VH_CONF"
      return 1
    fi
    log_ok "实例：$VW_CONTAINER  数据目录：$VW_DATA_DIR"
  else
    log_warn "未能确定 Vaultwarden 实例；SSH、1Panel、Fail2Ban、体检等功能不受影响"
  fi
  if panel_installed; then
    log_ok "已检测到 1Panel $(panel_version || true)；防火墙：$(fw_label)"
  else
    log_warn "未检测到 1pctl，1Panel 面板相关功能不可用"
  fi
  if vbm_installed; then
    log_ok "已检测到 vbm：建议在修改 Vaultwarden 设置前前往 vbm 手动备份"
  elif vbm_uninstalled; then
    log_warn "未检测到 vbm（vaultwarden-backup-manager），建议安装并配置数据备份"
  else
    log_warn "检测到 vbm 安装不完整；如需使用 vbm 备份，请先检查其配置和备份脚本"
  fi
}

first_setup() {
  local rc=0
  confirm_yes "初始化 $VH_STATE 并写入 $VH_CONF？" || return $?
  (with_lock first_setup_apply) || rc=$?
  ((rc != VH_EXIT_LOCKED)) || log_warn "首次配置未执行（退出码 $rc）"
}

restart_menu() {
  export VHM_AUTO_UPDATE_CHECKED=1
  exec bash "$VH_DIR/vh-launcher.sh" menu
}

# 预览目标提交后要求明确确认；返回 0 表示已更新
offer_update() {
  local rc=0 target_label
  source_verify || return 1
  target_label=$(source_commit_label "$UPD_TARGET")
  echo
  echo "发现更新：当前 $(source_commit_label "$UPD_BEFORE") → $target_label"
  source_show_pending || return 1
  VH_ASSUME_YES=0 confirm_yes '更新到上述版本？更新后菜单会重新加载' || return $?
  source_apply || rc=$?
  ((rc == VH_SOURCE_UPDATED)) || return 1
  log_ok "已更新到 $target_label，重新进入菜单"
}

update_source() { # 菜单 [28]
  local rc=0
  log_info "正在检查 GitHub 更新……"
  source_check || rc=$?
  if ((rc == VH_SOURCE_AVAILABLE)); then
    offer_update || return $?
    rc=0
    pause || rc=$?
    case $rc in
      0 | "$VH_EXIT_MENU") restart_menu ;;
      *) return "$rc" ;;
    esac
    return
  fi
  ((rc == 0)) && log_ok "已是最新版本（v$VH_VERSION）"
}

auto_update_source() { # 每次启动菜单时按 AUTO_UPDATE 检查一次
  [[ ${VHM_AUTO_UPDATE_CHECKED:-0} == 1 ]] && return 0
  export VHM_AUTO_UPDATE_CHECKED=1
  local rc=0
  [[ $(update_mode) == off ]] && return 0
  log_info "正在检查 GitHub 更新……"
  source_check 3 || rc=$?
  if ((rc != VH_SOURCE_AVAILABLE)); then
    return 0
  fi
  auto_update_pending
}

auto_update_pending() {
  local rc=0
  offer_update || rc=$?
  case $rc in
    0) restart_menu ;;
    "$VH_EXIT_MENU") return 0 ;;
    "$VH_EXIT_INPUT_EOF") exit 0 ;;
  esac
  log_info "本次未更新；可随时在 [28] 检查更新，或在 $VH_CONF 中设置 AUTO_UPDATE=off 关闭启动检查"
}

# 状态面板：每项都容错，读不到就显示「未知」
status_args() {
  local started=${EPOCHREALTIME/./}
  local VW_READ_SNAPSHOT=1 VW_CFG_READY=0
  local -A VW_INSPECT_DATA=() VW_CFG_DATA=()
  local port tfa pa pk f2b login_user ssh_view methods vw="未识别" panel="未安装"
  local VW_ENV_SNAPSHOT VW_ENV_SNAPSHOT_CONTAINER
  if ! login_user=$(ssh_login_user); then
    login_user="未识别"
  elif [[ $login_user != root ]]; then
    login_user="普通用户 $login_user"
  fi
  ssh_view=$(sshd_view 2>/dev/null) || ssh_view=""
  port=$(awk '$1 == "port" { print $2 }' <<<"$ssh_view" | paste -sd, -)
  methods=$(awk '$1 == "authenticationmethods" { $1 = ""; sub(/^ /, ""); print }' <<<"$ssh_view")
  if [[ $methods == *keyboard-interactive* ]] && tfa_pam_on 2>/dev/null; then
    tfa="已启用"
  elif tfa_pam_nullok 2>/dev/null; then
    tfa="PAM 带 nullok"
  else
    tfa="未启用"
  fi
  pa=$(awk '$1 == "passwordauthentication" { print $2 }' <<<"$ssh_view")
  case $pa in yes) pa="开" ;; no) pa="关" ;; *) pa="未知" ;; esac
  pk=$(awk '$1 == "pubkeyauthentication" { print $2 }' <<<"$ssh_view")
  case $pk in yes) pk="开" ;; no) pk="关" ;; *) pk="未知" ;; esac
  if vh_systemctl is-active --quiet fail2ban 2>/dev/null; then
    f2b="运行中（封禁 $(f2b_banned || echo ?)）"
  elif command -v fail2ban-client >/dev/null 2>&1; then
    f2b="未运行"
  else
    f2b="未安装"
  fi
  if panel_installed; then
    local pp
    pp=$(panel_port_of "$(panel_url)")
    if panel_active; then panel="运行中 · 端口 ${pp:-?}"; else panel="未运行"; fi
  fi
  if load_instance >/dev/null 2>&1 && vw_env_snapshot >/dev/null 2>&1; then
    local sig adm
    sig=$(vw_eff signups_allowed SIGNUPS_ALLOWED true)
    [[ $sig == false ]] && sig="注册关" || sig="注册开"
    case $(vw_admin_state) in
      off) adm="后台关" ;;
      argon2) adm="后台开（哈希令牌）" ;;
      plain) adm="后台开（明文令牌）" ;;
      notoken) adm="后台免令牌（危险）" ;;
    esac
    vw="$sig · $adm"
  fi
  printf '%s\n' "$VH_VERSION" "当前 SSH 登录用户：$login_user" \
    "SSH 端口：${port:-未知} · 密码登录：$pa · 密钥登录：$pk · 2FA：$tfa" \
    "1Panel：$panel · 防火墙：$(fw_label)" "Fail2Ban：$f2b · Vaultwarden：$vw"
  vh_timing "$started" menu-status
}

render_menu() {
  refresh_menu_status || return 1
  python3 - "${MENU_STATUS_LINES[@]}" <<'PYMENU'
import sys
import unicodedata

version, *status = sys.argv[1:]
W = 70

def width(s):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ("F", "W") else 1 for c in s)

def pad(s, align="left"):
    while width(s) > W:
        s = s[:-1]
    n = W - width(s)
    if align == "center":
        return " " * (n // 2) + s + " " * (n - n // 2)
    return s + " " * n

def row(s="", align="left"):
    if s and align == "left":
        s = "  " + s
    print("│" + pad(s, align) + "│")

def sep():
    print("├" + "─" * W + "┤")

print("╭" + "─" * W + "╮")
row("Vaultwarden Hardening Manager", "center")
row(f"v{version} · 1Panel Edition · Ubuntu / Debian", "center")
row("Powered by OmenTwwnmfm", "center")
row()
for line in status:
    row(line, "center")
sep()
sections = [
    ("01 · 快速操作", [
        "[01] 首次配置 / 识别 Vaultwarden 实例",
        "[02] VPS 安全体检（含 Docker，可按项处理）"]),
    ("02 · SSH 登录安全", [
        "[03] SSH 状态（端口、登录方式、2FA、当前会话）",
        "[04] 密码管理（root / 普通用户，修改后核对）",
        "[05] 密钥管理（按用户：列出 / 添加 / 删除）",
        "[06] 2FA 管理（按用户和用途：二维码 / 重绑 / 应急码）",
        "[07] 修改 SSH 端口（自动放通 iptables / UFW）",
        "[08] SSH 登录方式（账号、认证、sudo 与 root SSH）",
        "[09] 登录记录（成功、失败、来源 IP）"]),
    ("03 · 1Panel 面板", [
        "[10] 面板状态（版本、端口、安全入口、放行范围）",
        "[11] 修改面板端口",
        "[12] 修改面板用户名 / 密码",
        "[13] 切换监听地址（IPv4 / IPv6）",
        "[14] 启动 / 停止 / 重启 1Panel",
        "[15] 应急重置（安全入口、授权 IP、两步验证等）"]),
    ("04 · 防火墙（与 1Panel 同步）", [
        "[16] 防火墙规则（iptables / UFW；nftables 只读）"]),
    ("05 · Fail2Ban", [
        "[17] 安装 / 修改 SSH 防护配置（端口自动同步）",
        "[18] 状态、封禁列表、解封 IP"]),
    ("06 · Vaultwarden", [
        "[19] 状态总览（注册、邀请、后台、版本）",
        "[20] 开启 / 关闭注册",
        "[21] 后台 ADMIN（开启 / 更换令牌 / 关闭）",
        "[22] 用户列表",
        "[23] 安全选项（含 DOMAIN 与数据目录权限）"]),
    ("07 · 系统加固", [
        "[24] 自动安全更新",
        "[25] 内核网络参数加固"]),
    ("08 · 系统维护", [
        "[26] 变更记录与回滚（含删除记录）",
        "[27] 生成脱敏诊断报告",
        "[28] 检查 / 更新项目源码"]),
]
for title, items in sections:
    row(title)
    for item in items:
        row("    " + item)
    sep()
row("[00] 退出")
print("╰" + "─" * W + "╯")
PYMENU
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
trap cleanup_auto_update EXIT
trap 'exit 130' INT TERM HUP
while true; do
  export VH_MENU_MODE=1
  finish_auto_update
  start_auto_update
  [[ -t 1 ]] && clear
  render_menu
  c=''
  if read_user_input '请选择：' c; then
    :
  else
    rc=$?
    case $rc in
      "$VH_EXIT_MENU" | "$VH_EXIT_INPUT_EOF") exit 0 ;;
      *) exit 0 ;;
    esac
  fi
  case "$c" in
    0 | 00) exit 0 ;;
    01 | 1) run_manager_action first_setup ;;
    02 | 2) run vh-checkup.sh interactive ;;
    03 | 3) run vh-ssh.sh status ;;
    04 | 4) run vh-ssh.sh passwords ;;
    05 | 5) run vh-ssh.sh keys ;;
    06 | 6) run vh-ssh.sh 2fa-manage ;;
    07 | 7) run vh-ssh.sh port ;;
    08 | 8) run vh-ssh.sh auth-mode ;;
    09 | 9) run vh-ssh.sh logins ;;
    10) run vh-panel.sh status ;;
    11) run vh-panel.sh port ;;
    12) run vh-panel.sh account ;;
    13) run vh-panel.sh listen ;;
    14) run vh-panel.sh service ;;
    15) run vh-panel.sh reset ;;
    16) run vh-firewall.sh menu ;;
    17) run vh-fail2ban.sh setup ;;
    18) run vh-fail2ban.sh manage ;;
    19) run vh-vaultwarden.sh status ;;
    20) run vh-vaultwarden.sh signups ;;
    21) run vh-vaultwarden.sh admin ;;
    22) run vh-vaultwarden.sh users ;;
    23) run vh-vaultwarden.sh options ;;
    24) run vh-system.sh auto-updates ;;
    25) run vh-system.sh sysctl ;;
    26) run vh-changes.sh menu ;;
    27) run vh-diagnose.sh ;;
    28) run_manager_action update_source ;;
    *) log_warn "无效选项：$c"; sleep 1 ;;
  esac
done
