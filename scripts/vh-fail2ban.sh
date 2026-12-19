#!/usr/bin/env bash
# Fail2Ban：安装、SSH 防护配置（写入 jail.d/vhm-sshd.local，不改系统自带文件）、状态、封禁列表、解封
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

valid_time() { [[ $1 =~ ^[0-9]+[smhdw]?$ || $1 == -1 ]]; }
valid_ips() { # 白名单接受空格分隔的 IP / CIDR；解封只接受一个 IP
  python3 - "$1" "${2:-list}" <<'PY'
import ipaddress
import sys

parts = sys.argv[1].split()
try:
    if sys.argv[2] == 'single':
        if len(parts) != 1:
            sys.exit(1)
        ipaddress.ip_address(parts[0])
    else:
        for part in parts:
            ipaddress.ip_network(part, strict=False)
except ValueError:
    sys.exit(1)
PY
}
valid_retry_count() { [[ $1 =~ ^[1-9][0-9]?$ ]]; }

jail_get() { # jail_get KEY [默认值]；缺文件、缺键或空值时使用默认值
  local value
  value=$(sed -nE "s/^$1[[:space:]]*=[[:space:]]*(.*)$/\1/p" "$F2B_JAIL" 2>/dev/null | tail -n1) || value=
  printf '%s\n' "${value:-${2:-}}"
}

my_ip() { local a; read -r -a a <<<"${SSH_CONNECTION:-}"; echo "${a[0]:-}"; }

log_backend() { # Debian 12+/Ubuntu 24.04 默认没有 /var/log/auth.log
  if [[ -s /var/log/auth.log ]]; then echo auto; else echo systemd; fi
}

install_port_sync() {
  local rc=0
  f2b_sync_units_write || rc=$?
  ((rc != 2)) || return 1
  vh_systemctl daemon-reload &&
    vh_systemctl enable --now vhm-ssh-port-sync.path vhm-ssh-port-sync.timer &&
    { ((rc != 0)) || vh_systemctl restart vhm-ssh-port-sync.path vhm-ssh-port-sync.timer; }
}

setup() {
  title "Fail2Ban SSH 防护"
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || { log_err "未找到 apt-get，请手动安装 fail2ban"; return 1; }
    confirm_yes "未安装 Fail2Ban，现在安装？" || return "$(input_exit_status "$?" 0)"
    apt_install fail2ban || return 1
    if [[ $(log_backend) == systemd ]] && ! python3 -c 'import systemd' 2>/dev/null; then
      apt_install python3-systemd || log_warn "python3-systemd 未安装，Fail2Ban 的 journal 后端可能不可用"
    fi
  fi
  local port maxretry findtime bantime ignore me
  port=$(sshd_get port | sort -un | paste -sd,)
  me=$(my_ip)
  echo "SSH 端口（自动识别）：${port:-22}"
  [[ -d /opt/1panel ]] && log_warn "如果 1Panel「Fail2ban」页面也启用了 sshd 防护，两边会重复封禁，建议只保留 vhm 这一份"
  maxretry=$(read_default_validated "最多允许失败几次" "$(jail_get maxretry 5)" valid_retry_count '失败次数需为 1-99，请重新输入') || return "$(input_exit_status "$?" 0)"
  findtime=$(read_default_validated "统计时间窗口（如 10m、1h）" "$(jail_get findtime 10m)" valid_time '时间格式无效，请重新输入') || return "$(input_exit_status "$?" 0)"
  bantime=$(read_default_validated "封禁时长（如 1h、1d；-1 为永久）" "$(jail_get bantime 1d)" valid_time '时间格式无效，请重新输入') || return "$(input_exit_status "$?" 0)"
  ignore=$(jail_get ignoreip || true)
  ignore=${ignore#127.0.0.1/8 ::1}
  ignore=${ignore# }
  [[ -z $ignore && -n $me ]] && ignore=$me
  ignore=$(read_default_validated "白名单 IP（空格分隔，可留空；当前连接 IP：${me:-未知}）" "$ignore" valid_ips '白名单格式无效，请重新输入') || return "$(input_exit_status "$?" 0)"
  echo
  echo "将写入 $F2B_JAIL：端口 ${port:-22}，${findtime} 内失败 ${maxretry} 次封禁 ${bantime}，白名单 ${ignore:-无}"
  confirm_yes "确认保存并重启 Fail2Ban？" || return "$(input_exit_status "$?" 0)"
  change_begin "Fail2Ban SSH 防护：失败 $maxretry 次封禁 $bantime" fail2ban
  change_track "$F2B_JAIL" || return 1
  install -d -m 755 "$(dirname "$F2B_JAIL")"
  cat >"$F2B_JAIL" <<EOF
# 由 vhm 管理，可在 vhm [26] 中回滚
[sshd]
enabled = true
port = ${port:-22}
backend = $(log_backend)
maxretry = $maxretry
findtime = $findtime
bantime = $bantime
ignoreip = 127.0.0.1/8 ::1${ignore:+ $ignore}
EOF
  chmod 644 "$F2B_JAIL"
  local out
  if ! out=$(vh_bounded 10 fail2ban-client -t 2>&1); then
    log_err "Fail2Ban 配置检查未通过，已恢复：$(tail -n 3 <<<"$out")"
    change_rollback "$CHG_ID"
    return 1
  fi
  vh_systemctl enable fail2ban >/dev/null 2>&1 || true
  if ! vh_systemctl restart fail2ban || ! f2b_wait_ready; then
    log_err "Fail2Ban 启动失败，已恢复原配置。查看：journalctl -u fail2ban -n 30"
    change_rollback "$CHG_ID"
    return 1
  fi
  change_status applied
  f2b_sync_ssh_port || log_warn "sshd 当前端口与 Fail2Ban 配置不同，后台同步器会继续检查"
  install_port_sync || log_warn "自动 SSH 端口同步服务安装失败"
  log_ok "Fail2Ban SSH 防护已生效，端口由 systemd 实时监测并自动同步"
}

sync_port() {
  sleep 0.1
  f2b_sync_ssh_port
}

manage() {
  title "Fail2Ban 状态"
  command -v fail2ban-client >/dev/null 2>&1 || { log_warn "未安装 Fail2Ban，请先使用 [17]"; return 0; }
  vh_systemctl is-active --quiet fail2ban || { log_warn "Fail2Ban 未运行：systemctl status fail2ban"; return 0; }
  vh_bounded 5 fail2ban-client status 2>/dev/null | sed 's/^/  /'
  echo
  local status
  if ! status=$(vh_bounded 5 fail2ban-client status sshd 2>/dev/null); then
    log_warn "没有 sshd 防护，请使用 [17] 配置"
    return 0
  fi
  sed 's/^/  /' <<<"$status"
  [[ -f $F2B_JAIL ]] && echo "  配置：$F2B_JAIL（失败 $(jail_get maxretry) 次 / $(jail_get findtime) 内，封禁 $(jail_get bantime)）"
  echo
  local ip prompt="输入要解封的 IP（回车返回）: "
  [[ ${VH_MENU_MODE:-0} != 1 ]] || prompt="输入要解封的 IP（输入 0 返回管理台）: "
  while :; do
    read_user_input "$prompt" ip || return "$(input_exit_status "$?" 0)"
    [[ -n $ip || ${VH_MENU_MODE:-0} == 1 ]] || return 0
    if ! valid_ips "$ip" single; then
      log_err "IP 格式无效，请重新输入"
      continue
    fi
    if vh_bounded 5 fail2ban-client set sshd unbanip "$ip" >/dev/null 2>&1; then
      log_ok "已解封 $ip"
    else
      log_warn "$ip 不在 sshd 封禁列表中"
    fi
    [[ ${VH_MENU_MODE:-0} == 1 ]] || return 0
  done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case ${1:-manage} in
    setup) need_root; with_lock setup ;;
    manage) need_root; manage ;;
    sync-port) need_root; with_lock sync_port ;;
    *) die "未知参数：$1" ;;
  esac
fi
