# shellcheck shell=bash

access_admin_setting() {
  local value
  value=$(conf_get "$1" "$ACCESS_STATE" 2>/dev/null) && [[ -n $value ]] || return 1
  printf '%s\n' "$value"
}
access_admin_legacy_state() {
  [[ -f $ACCESS_STATE ]] && access_user >/dev/null &&
    ! grep -Eq '^ACCESS_(SSH_MODE|SUDO_MODE|SUDO_SECRET)=' "$ACCESS_STATE"
}
access_admin_ssh_mode() {
  local mode
  if mode=$(access_admin_setting ACCESS_SSH_MODE); then
    case $mode in key|key_password|key_totp|key_password_totp) printf '%s\n' "$mode" ;; *) return 1 ;; esac
  else
    access_admin_legacy_state && printf 'key_password_totp\n'
  fi
}
access_admin_sudo_mode() {
  local mode
  if mode=$(access_admin_setting ACCESS_SUDO_MODE); then
    case $mode in root_totp|user_totp|user_password) printf '%s\n' "$mode" ;; *) return 1 ;; esac
  else
    access_admin_legacy_state && printf 'user_totp\n'
  fi
}
access_admin_sudo_secret() {
  access_admin_setting ACCESS_SUDO_SECRET || {
    access_admin_legacy_state && printf '%s/%s/totp\n' "$ACCESS_SECRETS_DIR" "$(access_user)"
  }
}

access_sudo_mode_label() {
  case $1 in
    root_totp) printf 'root 密码 + root TOTP（每次，无缓存）\n' ;;
    user_totp) printf '登录用户密码 + 独立 sudo TOTP（每次，无缓存）\n' ;;
    user_password) printf '登录用户密码（每次，无缓存）\n' ;;
    *) printf '无法确认\n' ;;
  esac
}

access_status_user() {
  local user=$1 password mode profiles grant=0
  password=$(LC_ALL=C passwd -S "$user" 2>/dev/null | awk -v user="$user" '$1 == user {print $2}')
  case $password in P) password=有密码 ;; L|LK) password=已锁定 ;; NP) password=无密码 ;; *) password=无法确认 ;; esac
  if profiles=$(access_profile_list 2>/dev/null); then
    mode=$(awk -F'\t' -v user="$user" '$1 == user {print $2}' <<<"$profiles")
    if [[ -n $mode ]]; then
      mode="受管：$(auth_mode_label "$mode")（实效见 [03]）"
    else
      mode='沿用系统配置（认证方式见 [03]）'
    fi
  else
    mode='受管认证状态无法确认（请 [03] / [08] 核对）'
  fi
  if [[ $user == root ]]; then
    grant='UID 0'
  else
    access_sudo_list_rules "$user" || grant=$?
    case $grant in 0) grant=有sudo ;; 1) grant=无sudo ;; *) grant=sudo无法确认 ;; esac
  fi
  printf '%s：%s；%s；%s%s\n' "$user" "$password" "$mode" "$grant" "$([[ $(access_user 2>/dev/null) == "$user" ]] && printf '；管理员方案用户')"
}

access_status_summary() {
  local eff root_eff implementation user mode actual
  root_eff=$(sshd_eff_for root 2>/dev/null) || root_eff=''
  actual=$(awk '$1 == "permitrootlogin" { print $2 }' <<<"$root_eff")
  printf '  root SSH：%s\n' "${actual:-无法确认}"
  user=$(access_user 2>/dev/null || access_single_user 2>/dev/null || echo root)
  eff=$(sshd_eff_for "$user" 2>/dev/null) || eff=''
  if [[ -n $eff ]]; then
    actual=$(awk '$1 == "allowusers" { $1=""; sub(/^ /, ""); print }' <<<"$eff")
    printf '  AllowUsers：%s（DenyUsers/AllowGroups 等仍可能限制）\n' "${actual:-未设置}"
  else
    printf '  AllowUsers：无法确认\n'
  fi
  implementation=$(LC_ALL=C sudo -V 2>/dev/null) || implementation=''
  case $implementation in
    sudo-rs*) implementation=sudo-rs ;;
    'Sudo version '*) implementation=经典sudo ;;
    *) implementation=无法确认 ;;
  esac
  printf '  系统默认 sudo：%s\n' "$implementation"
  if user=$(access_user); then
    mode=$(access_admin_sudo_mode) || mode=''
    if [[ -n $mode ]] && access_sudo_verify "$user" "$(access_admin_sudo_secret)" "$mode" >/dev/null 2>&1; then
      printf '  管理员方案：%s；SSH %s；sudo %s\n' "$user" "$(auth_mode_label "$(access_admin_ssh_mode)")" "$(access_sudo_mode_label "$mode")"
    else
      printf '  管理员方案：记录为 %s；当前 sudo 策略无法确认（请 [08] 验证）\n' "$user"
    fi
  else
    if [[ -e $ACCESS_STATE ]]; then
      printf '  管理员方案：状态文件存在但无法识别，请在 [08] / [26] 核对\n'
    else
      printf '  管理员方案：未启用\n'
    fi
    user=$(access_single_user 2>/dev/null) || user=''
    [[ -z $user ]] || printf '  无 sudo + su 唯一入口方案：%s（提权状态请验证）\n' "$user"
  fi
  return 0
}
