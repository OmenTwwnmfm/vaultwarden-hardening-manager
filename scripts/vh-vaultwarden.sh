#!/usr/bin/env bash
# Vaultwarden 管理：状态、注册、后台 ADMIN、用户列表、安全选项
# 所有修改写入数据目录的 config.json（优先于 1Panel 应用参数，且 1Panel 升级/重建不会覆盖）
# 修改流程：提醒手动备份 → 记录原 config.json → 写入 → 重启容器 → 健康检查；失败自动恢复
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

need_instance() {
  load_instance || { log_err "未能确定 Vaultwarden 实例，请先运行 [01]"; exit 1; }
}

confirm_vw_change() {
  confirm_yes "$1？$(vw_backup_reminder)修改后会重启 Vaultwarden 并检查服务。"
}

onoff() { [[ $1 == true ]] && echo 开启 || echo 关闭; }

vw_version() {
  vh_bounded 10 docker exec "$VW_CONTAINER" /vaultwarden --version 2>/dev/null | awk '{ print $NF }' ||
    { vw_inspect_read "$VW_CONTAINER" && printf '%s\n' "${VW_INSPECT_DATA[$VW_CONTAINER:image]}"; }
}

show_status() {
  local VW_READ_SNAPSHOT=1 VW_CFG_READY=0
  local -A VW_INSPECT_DATA=() VW_CFG_DATA=()
  need_instance
  local VW_ENV_SNAPSHOT VW_ENV_SNAPSHOT_CONTAINER
  vw_env_snapshot || return 1
  title "Vaultwarden 状态"
  local health
  health=${VW_INSPECT_DATA[$VW_CONTAINER:state]}
  [[ -z ${VW_INSPECT_DATA[$VW_CONTAINER:health]} ]] || health+=" / ${VW_INSPECT_DATA[$VW_CONTAINER:health]}"
  printf '  %-16s %s\n' "容器" "$VW_CONTAINER（$health）"
  printf '  %-16s %s\n' "数据目录" "$VW_DATA_DIR"
  printf '  %-16s %s\n' "版本" "$(vw_version)"
  printf '  %-16s %s\n' "DOMAIN" "$(vw_domain_display "$(vw_eff domain DOMAIN "")")"
  printf '  %-16s %s（来源：%s）\n' "开放注册" "$(onoff "$(vw_eff signups_allowed SIGNUPS_ALLOWED true)")" "$(vw_src signups_allowed SIGNUPS_ALLOWED)"
  printf '  %-16s %s（来源：%s）\n' "邀请注册" "$(onoff "$(vw_eff invitations_allowed INVITATIONS_ALLOWED true)")" "$(vw_src invitations_allowed INVITATIONS_ALLOWED)"
  local adm
  case $(vw_admin_state) in
    off) adm="关闭" ;;
    argon2) adm="开启（argon2 哈希令牌）" ;;
    plain) adm="开启（明文令牌，建议更换为哈希）" ;;
    notoken) adm="开启且免令牌（危险）" ;;
  esac
  printf '  %-16s %s（来源：%s）\n' "后台 /admin" "$adm" "$(vw_src admin_token ADMIN_TOKEN)"
  echo
  echo "  安全选项："
  printf '    %-24s %s\n' "密码提示" "$(onoff "$(vw_eff password_hints_allowed PASSWORD_HINTS_ALLOWED true)")"
  printf '    %-24s %s\n' "登录页直接显示密码提示" "$(onoff "$(vw_eff show_password_hint SHOW_PASSWORD_HINT false)")"
  printf '    %-24s %s\n' "Send" "$(onoff "$(vw_eff sends_allowed SENDS_ALLOWED true)")"
  printf '    %-24s %s\n' "紧急访问" "$(onoff "$(vw_eff emergency_access_allowed EMERGENCY_ACCESS_ALLOWED true)")"
  local org
  org=$(vw_eff org_creation_users ORG_CREATION_USERS "")
  printf '    %-24s %s\n' "可创建组织的用户" "${org:-所有人}"
  printf '    %-24s %s\n' "图标服务" "$(vw_eff icon_service ICON_SERVICE internal)"
  if [[ -n $(vw_env SIGNUPS_ALLOWED)$(vw_env ADMIN_TOKEN) ]] && [[ -f $VW_DATA_DIR/config.json ]]; then
    echo
    log_info "config.json 中的设置优先于 1Panel 应用参数；以上为实际生效值"
  fi
}

toggle_signups() {
  need_instance
  local cur want
  cur=$(vw_eff signups_allowed SIGNUPS_ALLOWED true)
  title "开放注册"
  echo "当前：$(onoff "$cur")（来源：$(vw_src signups_allowed SIGNUPS_ALLOWED)）"
  echo "邀请注册：$(onoff "$(vw_eff invitations_allowed INVITATIONS_ALLOWED true)")（组织管理员可邀请新用户，与开放注册无关）"
  echo
  echo "  [1] 开启开放注册   [2] 关闭开放注册"
  echo "  [3] 开启邀请注册   [4] 关闭邀请注册   [0] 返回"
  local c key desc
  c=$(read_choice "请选择：" '0 1 2 3 4') || return "$(input_exit_status "$?" 0)"
  case $c in
    1) key=signups_allowed want=true desc="开启开放注册" ;;
    2) key=signups_allowed want=false desc="关闭开放注册" ;;
    3) key=invitations_allowed want=true desc="开启邀请注册" ;;
    4) key=invitations_allowed want=false desc="关闭邀请注册" ;;
    0) return 0 ;;
  esac
  set_signups_option "$key" "$want" "$desc"
}

set_signups_option() {
  local key=$1 want=$2 desc=$3
  [[ $key == signups_allowed && $want == true ]] &&
    log_warn "开启后任何能访问域名的人都可以注册账号。建议注册完自己的账号后立即关闭"
  confirm_vw_change "$desc" || return "$(input_exit_status "$?" 0)"
  vw_apply "$desc" "$(printf '%s\t%s' "$key" "$want")"
}

signups_off() {
  need_instance
  if [[ $(vw_eff signups_allowed SIGNUPS_ALLOWED true) == false ]]; then
    log_ok "开放注册已关闭"
    return 0
  fi
  set_signups_option signups_allowed false "关闭开放注册"
}

# ---------- 后台 ADMIN ----------
argon2_hash() { # 从标准输入读取密码，输出 PHC 格式 argon2id 哈希（参数与 vaultwarden hash 的 OWASP 预设一致）
  local salt
  salt=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
  argon2 "$salt" -e -id -k 19456 -t 2 -p 1
}

ensure_argon2() {
  command -v argon2 >/dev/null 2>&1 && return 0
  command -v apt-get >/dev/null 2>&1 || { log_err "需要 argon2 命令，请手动安装"; return 1; }
  confirm_yes "生成哈希需要安装 argon2 软件包，现在安装？" || return $?
  apt_install argon2 || return 1
}

set_admin_token() {
  ensure_argon2 || return $?
  local mode pw pw2 hash saved
  echo "  [1] 自动生成随机密码（推荐）   [2] 自己输入密码"
  while :; do
    read_user_input "请选择 [1]：" mode || return "$(input_exit_status "$?" 0)"
    mode=${mode:-1}
    [[ $mode == 1 || $mode == 2 ]] && break
    log_err "请输入 1 或 2"
  done
  if [[ $mode == 2 ]]; then
    while :; do
      read_user_input "输入后台密码（至少 12 位）：" pw silent || return "$(input_exit_status "$?" 0)"
      echo
      if ((${#pw} < 12)); then log_err "密码太短，请重新输入至少 12 位的密码"; continue; fi
      break
    done
    while :; do
      read_user_input "再输入一次：" pw2 silent || return "$(input_exit_status "$?" 0)"
      echo
      [[ $pw == "$pw2" ]] && break
      log_err "两次输入不一致，请再次确认刚才的密码"
    done
  else
    pw=$(head -c 24 /dev/urandom | base64 | tr -d '/+=\n' | head -c 28)
  fi
  hash=$(printf '%s' "$pw" | argon2_hash) || { log_err "生成哈希失败"; return 1; }
  [[ $hash == '$argon2id$'* ]] || { log_err "生成哈希失败"; return 1; }
  if [[ ${mode:-1} != 2 ]]; then
    echo
    printf '%s后台密码（只显示这一次，请立即保存到密码管理器）：%s\n\n    %s\n\n' "$C_Y" "$C_0" "$pw"
    while :; do
      read_user_input "已保存？按 Enter 继续（0 返回管理台） " saved || return "$(input_exit_status "$?" 0)"
      [[ ${VH_MENU_MODE:-0} == 1 ]] || break
      [[ -z $saved ]] && break
      log_err "保存后请按 Enter 继续，或输入 0 返回管理台"
    done
  fi
  unset pw pw2
  log_info "config.json 中只保存 argon2 哈希，不保存密码本身"
  confirm_vw_change "开启后台并设置该密码" || return "$(input_exit_status "$?" 0)"
  vw_apply "设置后台 ADMIN 令牌（argon2）" "$(printf 'admin_token\t"%s"\ndisable_admin_token\tfalse' "$hash")"
}

disable_admin() {
  need_instance
  if [[ $(vw_admin_state) == off ]]; then
    log_ok "后台 /admin 已关闭"
    return 0
  fi
  log_info "关闭后 /admin 页面不可访问；以后需要时可在这里重新开启"
  confirm_vw_change "关闭后台 /admin" || return "$(input_exit_status "$?" 0)"
  # 空字符串会覆盖 1Panel 应用参数中的 ADMIN_TOKEN，使后台保持关闭
  vw_apply "关闭后台 ADMIN" "$(printf 'admin_token\t""\ndisable_admin_token\tfalse')"
}

admin_menu() {
  need_instance
  title "后台 ADMIN"
  local st
  st=$(vw_admin_state)
  case $st in
    off) echo "当前：关闭" ;;
    argon2) echo "当前：开启（argon2 哈希令牌）" ;;
    plain) log_warn "当前：开启，但令牌是明文保存的，建议更换为哈希" ;;
    notoken) log_warn "当前：开启且免令牌，任何人都能进入后台！" ;;
  esac
  local domain
  domain=$(vw_eff domain DOMAIN "")
  if vw_domain_validate "$domain" >/dev/null 2>&1; then echo "后台地址：${domain%/}/admin"; fi
  echo
  echo "  [1] 开启后台 / 更换密码"
  echo "  [2] 关闭后台"
  echo "  [0] 返回"
  local c
  c=$(read_choice "请选择：" '0 1 2') || return "$(input_exit_status "$?" 0)"
  case $c in
    1) set_admin_token || return $? ;;
    2) disable_admin || return $? ;;
    0) return 0 ;;
  esac
  echo
  echo "建议：在 1Panel 网站的反向代理中只允许你的 IP 访问 /admin，不用时关闭后台。"
}

# ---------- 用户列表 ----------
list_users() {
  need_instance
  title "用户列表（只读）"
  local db=$VW_DATA_DIR/db.sqlite3 url
  url=$(vw_env DATABASE_URL)
  if [[ -n $url && $url != *sqlite* && $url != /* && $url != data/* ]]; then
    log_warn "该实例使用外部数据库（非 SQLite），暂不支持列出用户"
    return 0
  fi
  [[ -f $db ]] || { log_err "找不到数据库 $db"; return 1; }
  python3 - "$db" <<'PY'
import sqlite3, sys
try:
    con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
except sqlite3.Error as exc:
    sys.exit(f"[错误] 无法只读打开数据库：{exc}")
cols = {r[1] for r in con.execute("PRAGMA table_info(users)")}
tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
enabled = "u.enabled" if "enabled" in cols else "1"
# atype 100 为「记住此设备」，>= 1000 为尚未完成的设置，均不算已开启两步验证
tfa = ("(SELECT COUNT(*) FROM twofactor t WHERE t.user_uuid = u.uuid AND t.enabled AND t.atype < 1000 AND t.atype != 100)"
       if "twofactor" in tables else "0")
last = "(SELECT MAX(d.updated_at) FROM devices d WHERE d.user_uuid = u.uuid)" if "devices" in tables else "NULL"
rows = con.execute(f"SELECT u.email, u.created_at, {last}, {tfa}, {enabled} FROM users u ORDER BY u.created_at").fetchall()
if not rows:
    print("  没有用户")
    sys.exit(0)
print(f"  {'邮箱':<34}{'注册时间':<22}{'最近活动':<22}{'两步验证':<10}状态")
for email, created, seen, n2fa, en in rows:
    print(f"  {email:<36}{(created or '-')[:19]:<26}{(seen or '-')[:19]:<26}{'已开启' if n2fa else '未开启':<10}{'正常' if en else '已禁用'}")
print(f"\n  共 {len(rows)} 个用户。时间为 UTC。")
PY
  echo
  echo "不认识的账号请到后台 /admin →「Users」中禁用或删除（vhm 不修改数据库）。"
}

# ---------- 安全选项 ----------
prompt_domain_set() {
  local value prompt='输入 HTTPS DOMAIN（留空取消）：'
  [[ ${VH_MENU_MODE:-0} != 1 ]] || prompt='输入 HTTPS DOMAIN（0 返回管理台）：'
  echo "请输入已配置 HTTPS 的 Vaultwarden 公开地址。修改 DOMAIN 不会设置 DNS、证书或反向代理。"
  while true; do
    read_user_input "$prompt" value || return "$(input_exit_status "$?" 0)"
    if [[ -z $value ]]; then
      [[ ${VH_MENU_MODE:-0} == 1 ]] || return 0
      log_err "DOMAIN 不能为空，请输入 HTTPS 地址，或输入 0 返回管理台"
      continue
    fi
    if vw_domain_validate "$value"; then break; fi
  done
  confirm_vw_change "将 Vaultwarden DOMAIN 设置为 $value" || return "$(input_exit_status "$?" 0)"
  vw_domain_set "$value"
}

domain_set_from_checkup() {
  need_instance
  title "设置 Vaultwarden DOMAIN"
  printf '当前生效值：%s\n' "$(vw_domain_display "$(vw_eff domain DOMAIN "")")"
  prompt_domain_set
}

domain_menu() {
  need_instance
  local cur src choice fallback rc
  cur=$(vw_eff domain DOMAIN "")
  src=$(vw_src domain DOMAIN)
  title "Vaultwarden DOMAIN"
  printf '当前生效值：%s\n来源：%s\n' "$(vw_domain_display "$cur")" "$src"
  echo "DOMAIN 应为公开访问 Vaultwarden 的 HTTPS 基础地址，例如 https://vault.example.com。"
  echo "可带非根路径；不要填写账号、密码、查询参数或片段。"
  echo
  echo "  [1] 设置 / 修改 DOMAIN"
  echo "  [2] 移除 config.json 覆盖，恢复 1Panel 环境变量 / 默认值"
  echo "  [0] 返回"
  while true; do
    if [[ ${VH_MENU_MODE:-0} == 1 ]]; then
      choice=$(read_choice "请选择（0 返回管理台）：" '0 1 2') || return "$(input_exit_status "$?" 0)"
    else
      choice=$(read_default_choice "请选择：[0] " 0 '0 1 2') || return "$(input_exit_status "$?" 0)"
    fi
    case ${choice:-0} in
      0) return 0 ;;
      1) prompt_domain_set; return $? ;;
      2)
        if [[ $src != config.json ]]; then
          log_info "当前 DOMAIN 不由 config.json 覆盖，无需恢复。"
          continue
        fi
        fallback=$(vw_env DOMAIN || true)
        if [[ -n $fallback ]] && ! vw_domain_validate "$fallback" >/dev/null 2>&1; then
          log_err "DOMAIN 环境变量不是有效的 HTTPS 地址。请先修正环境变量再移除覆盖。"
          continue
        fi
        echo "移除覆盖后将使用 DOMAIN 环境变量：${fallback:-未设置（Vaultwarden 默认值）}"
        confirm_vw_change "恢复 1Panel 环境变量 / 默认值" || {
          rc=$?
          [[ ${VH_MENU_MODE:-0} != 1 ]] || return "$rc"
          continue
        }
        vw_domain_reset
        return $? ;;
      *) log_err "无效选项，请输入 0、1 或 2；当前仍停留在 DOMAIN 菜单。" ;;
    esac
  done
}

set_data_permissions() (
  need_instance
  local preflight=0 rc=0
  title "Vaultwarden 数据目录权限"
  echo "移除数据目录及其直接敏感项（数据库、配置、密钥、附件和发送目录）的组及其他用户权限。"
  echo "SQLite 重建的 WAL/SHM 文件由数据目录权限保护。"
  vw_permissions_preflight || preflight=$?
  case $preflight in
    0) ;;
    3) log_ok "敏感数据路径已没有组及其他用户权限。"; return 0 ;;
    *) return 1 ;;
  esac
  confirm_vw_change "收紧以上数据路径权限" || return "$(input_exit_status "$?" 0)"
  change_begin "收紧 Vaultwarden 数据目录敏感路径权限" vw-permissions || return 1
  if ! vw_permissions_apply "$CHG_DIR"; then
    if [[ -f $CHG_DIR/permissions.json ]]; then
      change_rollback "$CHG_ID" || log_err "权限修改未能自动恢复，请在 [26] 重试"
    else
      change_status rolled_back || log_err "无法关闭未应用的权限变更记录，请在 [26] 检查"
    fi
    return 1
  fi
  if vw_restart_check; then
    change_status applied
    log_ok "数据路径权限已收紧（变更 $CHG_ID，可在 [26] 回滚）"
  else
    log_err "重启或健康检查失败，正在恢复原权限并重启 Vaultwarden……"
    change_rollback "$CHG_ID" || { log_err "权限回滚失败，请立即在 [26] 重试"; rc=1; }
    rc=1
  fi
  return "$rc"
)

options_menu() {
  need_instance
  title "安全选项"
  local hints show sends emerg org icon
  hints=$(vw_eff password_hints_allowed PASSWORD_HINTS_ALLOWED true)
  show=$(vw_eff show_password_hint SHOW_PASSWORD_HINT false)
  sends=$(vw_eff sends_allowed SENDS_ALLOWED true)
  emerg=$(vw_eff emergency_access_allowed EMERGENCY_ACCESS_ALLOWED true)
  org=$(vw_eff org_creation_users ORG_CREATION_USERS "")
  icon=$(vw_eff icon_service ICON_SERVICE internal)
  printf '  [1] 密码提示                 %s（建议关闭：提示常常就是密码本身）\n' "$(onoff "$hints")"
  printf '  [2] 登录页直接显示密码提示   %s（建议关闭：未配置邮件时会把提示直接显示给任何人）\n' "$(onoff "$show")"
  printf '  [3] Send                     %s（不用分享功能可关闭）\n' "$(onoff "$sends")"
  printf '  [4] 紧急访问                 %s（不用可关闭）\n' "$(onoff "$emerg")"
  printf '  [5] 可创建组织的用户         %s\n' "${org:-所有人}"
  printf '  [6] 图标服务                 %s（建议 internal：外部服务会获知你保存了哪些网站）\n' "$icon"
  echo "  [7] 一键推荐设置（关闭 1、2、4，组织仅允许指定邮箱，图标服务 internal；Send 保持不变）"
  echo "  [8] DOMAIN（设置、修改或恢复 1Panel 环境变量）"
  echo "  [9] 收紧数据目录敏感路径权限"
  echo "  [0] 返回"
  local c upd="" desc
  c=$(read_choice "请选择：" '0 1 2 3 4 5 6 7 8 9') || return "$(input_exit_status "$?" 0)"
  case $c in
    0) return 0 ;;
    1) upd=$(printf 'password_hints_allowed\t%s' "$([[ $hints == true ]] && echo false || echo true)") desc="密码提示：$(onoff "$([[ $hints == true ]] && echo false || echo true)")" ;;
    2) upd=$(printf 'show_password_hint\t%s' "$([[ $show == true ]] && echo false || echo true)") desc="显示密码提示：$(onoff "$([[ $show == true ]] && echo false || echo true)")" ;;
    3) upd=$(printf 'sends_allowed\t%s' "$([[ $sends == true ]] && echo false || echo true)") desc="Send：$(onoff "$([[ $sends == true ]] && echo false || echo true)")" ;;
    4) upd=$(printf 'emergency_access_allowed\t%s' "$([[ $emerg == true ]] && echo false || echo true)") desc="紧急访问：$(onoff "$([[ $emerg == true ]] && echo false || echo true)")" ;;
    5 | 7)
      local who
      echo "可创建组织的用户：all = 所有人，none = 禁止所有人，或填写邮箱（多个用英文逗号分隔）"
      who=$(read_default_validated "设置为" "${org:-all}" valid_org_creation_users '格式无效，请重新输入') || return "$(input_exit_status "$?" 0)"
      [[ $who == all ]] && who=""
      if [[ $c == 5 ]]; then
        upd=$(printf 'org_creation_users\t"%s"' "$who") desc="可创建组织的用户：${who:-所有人}"
      else
        upd=$(printf 'password_hints_allowed\tfalse\nshow_password_hint\tfalse\nemergency_access_allowed\tfalse\norg_creation_users\t"%s"\nicon_service\t"internal"' "$who")
        desc="Vaultwarden 推荐安全选项"
      fi
      ;;
    8) menu_loop domain_menu; return $? ;;
    9) set_data_permissions; return $? ;;
    6)
      local svc
      svc=$(read_default_choice "图标服务（internal / bitwarden / duckduckgo / google）[internal] " internal 'internal bitwarden duckduckgo google') || return "$(input_exit_status "$?" 0)"
      upd=$(printf 'icon_service\t"%s"' "$svc") desc="图标服务：$svc"
      ;;
    *) return 0 ;;
  esac
  confirm_vw_change "应用「$desc」" || return "$(input_exit_status "$?" 0)"
  vw_apply "$desc" "$upd"
}

valid_org_creation_users() { [[ $1 =~ ^[A-Za-z0-9._%+@,-]+$ ]]; }

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
case ${1:-status} in
  status) show_status ;;
  signups) need_root; with_lock menu_loop toggle_signups ;;
  signups-off) need_root; with_lock signups_off ;;
  admin) need_root; with_lock menu_loop admin_menu ;;
  admin-off) need_root; with_lock disable_admin ;;
  users) list_users ;;
  domain) need_root; with_lock menu_loop domain_menu ;;
  domain-set) need_root; with_lock domain_set_from_checkup ;;
  permissions) need_root; with_lock set_data_permissions ;;
  options) need_root; with_lock menu_loop options_menu ;;
  *) die "未知参数：$1" ;;
esac
