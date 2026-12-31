# shellcheck shell=bash

access_totp_menu() {
  local choice user mode secret
  title '[06] 2FA 管理：按用途选择'
  access_status_summary
  access_profile_list >/dev/null || { log_err '受管 SSH 状态无法确认，未进入 TOTP 管理'; return 1; }
  echo '  [1] 某用户的 SSH 登录 TOTP（含受管 root SSH）'
  echo '  [2] root 的 sudo 专用 TOTP    [3] root SSH TOTP（旧版 legacy）    [0] 返回'
  choice=$(read_choice '请选择：' '0 1 2 3') || return "$(_ssh_input_status "$?" 0)"
  case $choice in
    1)
      user=$(access_choose_user) || return "$(_ssh_input_status "$?" 0)"
      access_context "$user" || return 1
      mode=$(access_profile_get "$user" 2>/dev/null) || { log_info '未独立配置 SSH，请先在 [08] 配置；旧 root SSH 绑定请选择 [3]'; return 0; }
      [[ $mode == *_totp ]] || { log_info '该用户的 SSH 登录不依赖 TOTP，请先在 [08] 配置'; return 0; }
      if access_active && [[ $user == "$(access_user)" && $(access_admin_sudo_secret) == "$ACCESS_GA_FILE" ]]; then
        log_warn '这是旧版 SSH / sudo 共用绑定；重绑会同时更改两种用途。'
        access_tfa_manage
      else
        menu_loop access_totp_object "$user" "$ACCESS_GA_FILE" ssh
      fi
      ;;
    2)
      user=$(access_user) || { log_info '未启用管理员 sudo TOTP'; return 0; }
      [[ $(access_admin_sudo_mode) != user_password ]] || { log_info '当前 sudo 不使用 TOTP'; return 0; }
      secret=$(access_admin_sudo_secret) || return 1
      if [[ $secret != "$ACCESS_SECRETS_DIR/root/sudo-totp" ]]; then
        log_warn '旧方案 SSH / sudo 共用绑定，将进入兼容管理。'
        access_tfa_manage
      else
        menu_loop access_totp_object "$user" "$secret" sudo
      fi
      ;;
    3)
      if access_profile_get root >/dev/null 2>&1; then log_err 'root 已使用独立 SSH 绑定，请选择 [1]，不操作遗留文件'; return 1; fi
      menu_loop access_totp_object root "$GA_FILE" legacy
      ;;
  esac
}

access_totp_rebind() (
  local user=$1 secret=$2 purpose=$3 temp_dir newga kind='' ACCESS_DEADLINE
  access_context "$user" && access_safe_path "$secret" && time_synced && ga_install || return 1
  if access_active && [[ $user == "$(access_user)" ]]; then
    if access_admin_legacy_state; then kind=strong; else kind='admin'; fi
    access_admin_check >/dev/null || { log_err '现有管理员策略校验失败，未重绑'; return 1; }
  fi
  echo '重新绑定后旧验证码/应急码失效；回滚可恢复旧文件，但必须仍保存旧验证器。新种子不进入日志。'
  VH_ASSUME_YES=0 confirm_yes "重新绑定 $user 的 $purpose TOTP？" || return "$(_ssh_input_status "$?" 0)"
  temp_dir=$(mktemp -d) || return 1
  trap 'rm -rf -- "$temp_dir"' EXIT
  newga=$(GA_FILE="$temp_dir/totp" GA_ACCOUNT="$user-$purpose" ga_bind_new) || return "$?"
  change_begin "重新绑定 $user 的 $purpose TOTP（回滚需保留旧验证器）" || return 1
  if ! change_track "$secret"; then change_status rolled_back; return 1; fi
  if [[ $kind == admin ]]; then
    if ! { printf 'admin\n' >"$CHG_DIR/access-kind" &&
      access_admin_ssh_mode >"$CHG_DIR/access-ssh-mode" && access_admin_sudo_mode >"$CHG_DIR/access-sudo-mode" &&
      access_admin_sudo_secret >"$CHG_DIR/access-sudo-secret"; }; then change_status rolled_back; return 1; fi
  fi
  ACCESS_DEADLINE=$((SECONDS + GUARD_SECONDS))
  guard_start || return 1
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < ACCESS_DEADLINE)) || exit 1
    install -d -o root -g root -m 700 "$(dirname "$secret")" && install -o root -g root -m 600 "$newga" "$secret"
  ); then guard_abort; return 1; fi
  if [[ -n $kind ]]; then
    access_wait_verify final "$kind" || { local rc=$?; guard_abort; return "$rc"; }
  else
    guard_wait_confirm "ssh -o ControlMaster=no -o ControlPath=none -p $(cur_ports | head -n1) $user@$(server_ip)" || {
      local rc=$?
      guard_abort
      return "$rc"
    }
  fi
  guard_confirm "$ACCESS_DEADLINE"
)

access_totp_object() (
  local user=$1 secret=$2 purpose=$3 choice codes
  access_safe_path "$secret" || return 1
  title "$user 的 $purpose TOTP"
  [[ -f $secret ]] || { log_info '尚未绑定；请先在 [08] 配置对应用途'; return 0; }
  echo '二维码、密钥、应急码都属于敏感凭据；请勿在录屏或会话日志中展示。'
  echo '  [1] 显示二维码    [2] 重新绑定    [3] 查看应急码    [4] 关闭    [0] 返回'
  choice=$(read_choice '请选择：' '0 1 2 3 4') || return "$(_ssh_input_status "$?" 0)"
  case $choice in
    1) VH_ASSUME_YES=0 confirm_yes '二维码等同认证密钥，确认显示？' && GA_FILE="$secret" GA_ACCOUNT="$user-$purpose" ga_show_qr "$secret" ;;
    2) access_totp_rebind "$user" "$secret" "$purpose" ;;
    3)
      VH_ASSUME_YES=0 confirm_yes '确认显示一次性应急码？' || return "$(_ssh_input_status "$?" 0)"
      codes=$(grep -E '^[0-9]{8}$' "$secret" || true)
      if [[ -n $codes ]]; then printf '%s\n' "$codes"; else log_warn '应急码已用完，请重新绑定'; fi
      ;;
    4) log_err '拒绝单独关闭：可能被 SSH 或 sudo 依赖。请在 [26] 回滚对应方案，或在 [08] 安全更改登录方式后再处理绑定。'; return 1 ;;
  esac
)
