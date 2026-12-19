#!/usr/bin/env bash
# SSH 登录安全：状态、登录密钥、端口、2FA（密钥 + 动态口令，仅 root）、登录记录
# 所有修改：先记录原文件 → 修改 → sshd -t 与生效值校验 → 重载 → 5 分钟防锁死保护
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


# 控制台导航状态必须穿过 SSH 向导传给主菜单；独立命令保留原取消返回值。
_ssh_input_status() {
  if declare -F input_exit_status >/dev/null 2>&1; then
    input_exit_status "$@"
    return
  fi
  if [[ ${VH_MENU_MODE:-0} == 1 && ( $1 == 90 || $1 == 91 ) ]]; then
    printf '%s\n' "$1"
  else
    printf '%s\n' "${2:-1}"
  fi
}


# ---------- 通用 ----------
server_ip() {
  local a
  read -r -a a <<<"${SSH_CONNECTION:-}"
  if [[ -n ${a[2]:-} ]]; then echo "${a[2]}"; else hostname -I 2>/dev/null | awk '{ print $1 }'; fi
}

cur_ports() { sshd_get port | sort -un; }

test_cmd() { echo "ssh -p ${1:-$(cur_ports | head -n1)} $(access_user || echo root)@$(server_ip)"; }

vh_path_trusted "$VH_DIR/lib/ssh-console-keys.sh" || exit 1
# shellcheck source=scripts/lib/ssh-console-keys.sh
source "$VH_DIR/lib/ssh-console-keys.sh"
vh_path_trusted "$VH_DIR/lib/ssh-console-status.sh" || exit 1
# shellcheck source=scripts/lib/ssh-console-status.sh
source "$VH_DIR/lib/ssh-console-status.sh"
vh_path_trusted "$VH_DIR/lib/ssh-console-ports.sh" || exit 1
# shellcheck source=scripts/lib/ssh-console-ports.sh
source "$VH_DIR/lib/ssh-console-ports.sh"
vh_path_trusted "$VH_DIR/lib/ssh-console-auth.sh" || exit 1
# shellcheck source=scripts/lib/ssh-console-auth.sh
source "$VH_DIR/lib/ssh-console-auth.sh"

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case ${1:-status} in
    status) show_status ;;
    passwords) need_root; bash "$VH_DIR/vh-access.sh" passwords ;;
    keys) need_root; with_lock keys_menu ;;
    port) need_root; with_lock change_port ;;
    x11-off) need_root; with_lock disable_x11_forwarding ;;
    2fa-enable | auth-mode) need_root; with_lock auth_mode_menu ;;
    2fa-manage) need_root; with_lock tfa_manage ;;
    logins) show_logins ;;
    *) die "未知参数：$1" ;;
  esac
fi
