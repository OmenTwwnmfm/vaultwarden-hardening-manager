# shellcheck shell=bash

access_password_root_lock_safe() {
  local user mode secret
  if [[ -e $ACCESS_STATE || -e $PAM_ACCESS_SUDO || -e $SUDOERS_ACCESS ]]; then
    user=$(access_user) && mode=$(access_admin_sudo_mode) && secret=$(access_admin_sudo_secret) || {
      log_err '管理员认证状态不完整，不能确认锁 root 是否安全；请先在 [26] 核对或回滚。'; return 1;
    }
    [[ $mode != root_totp ]] || { log_err '当前方案依赖 root 口令，禁止锁 root；请先在 [26] 回滚。'; return 1; }
    access_sudo_verify "$user" "$secret" "$mode" >/dev/null 2>&1 || {
      log_err '实际 sudo 策略存在漂移或无法确认，拒绝锁 root。'; return 1;
    }
  fi
}

access_password_change() (
  local user=$1 action=${2:-change} status expected=P option='' mode profiles
  access_context "$user" || return 1
  case $action in
    change) ;;
    lock)
      [[ $user != root ]] || access_password_root_lock_safe || return 1
      if [[ $user == "$(access_user 2>/dev/null)" || $user == "$(access_single_user 2>/dev/null)" ]]; then
        log_err '不能锁定当前唯一 SSH/管理员入口的密码；请先回滚方案。'
        return 1
      fi
      profiles=$(access_profile_list 2>/dev/null) || {
        log_err '不能确认受管登录状态，拒绝锁定；请先核对 [03] / [08]。'; return 1;
      }
      mode=$(awk -F'\t' -v user="$user" '$1 == user {print $2}' <<<"$profiles")
      case $mode in
        password|password_totp|key_password|key_password_totp)
          log_err '该用户受管 SSH 登录依赖账户密码，请先在 [08] 改为不依赖密码的方式。'; return 1 ;;
      esac
      option=-l expected=L ;;
    unlock) option=-u ;;
    *) return 1 ;;
  esac
  echo "将通过系统 passwd 对 $user 执行 $action；不保存新旧密码，不影响现有会话。"
  echo '此动作不能回滚。root 操作者不额外验证旧密码；修改 root 密码也影响 rootpw sudo 和 su。锁定可能中断新登录。'
  VH_ASSUME_YES=0 confirm_yes '已保留应急控制台，确认执行？' || return "$(_ssh_input_status "$?" 0)"
  [[ $action != change ]] || access_password_terminal || { log_err '修改密码需要交互终端'; return 1; }
  change_begin "$user 的密码管理：$action（不可回滚）" || return 1
  printf '密码/锁定状态不能自动恢复；请使用 passwd 重新设置。\n' >"$CHG_DIR/irreversible" || { change_status rolled_back; return 1; }
  if { [[ -n $option ]] && passwd "$option" "$user"; } || { [[ -z $option ]] && passwd "$user"; }; then
    status=$(LC_ALL=C passwd -S "$user" 2>/dev/null | awk -v user="$user" '$1 == user {print $2}')
    change_status applied || return 1
    if [[ $status == "$expected" || ( $expected == L && $status == LK ) ]]; then
      log_ok "$user 密码操作完成，状态 $status 已核对；这不代表已验证新密码登录。"
      return 0
    fi
    log_err "passwd 已执行，但状态 ${status:-未知} 不符合预期 $expected；请在控制台人工核对，不能宣称成功。"
  else
    change_status applied
    log_err 'passwd 未确认成功，系统状态可能已部分改变；请人工核对，不能回滚密码。'
  fi
  return 1
)

access_password_menu() {
  local user choice
  title '[04] 密码管理'
  access_status_summary
  user=$(access_choose_user) || return "$(_ssh_input_status "$?" 0)"
  access_status_user "$user"
  echo '  [1] 修改密码    [2] 锁定密码    [3] 解锁密码    [0] 返回'
  choice=$(read_choice '请选择：' '0 1 2 3') || return "$(_ssh_input_status "$?" 0)"
  case $choice in
    1) access_password_change "$user" ;;
    2) access_password_change "$user" lock ;;
    3) access_password_change "$user" unlock ;;
  esac
}
