# shellcheck shell=bash

access_admin_choose_user() {
  local user uid home shell choice index
  local users=() choices='0'
  while IFS=: read -r user _ uid _ _ home shell; do
    if access_user_name_ok "$user" && [[ $uid =~ ^[1-9][0-9]{3,4}$ && $uid -lt 65534 && $home == /* ]] && access_login_shell_ok "$shell"; then
      users+=("$user")
      index=${#users[@]}
      choices+=" $index"
      printf '  [%s] ' "$index" >&2
      access_status_user "$user" >&2
    fi
  done <"$ACCESS_PASSWD_FILE"
  index=$((${#users[@]} + 1))
  printf '  [%s] 新建普通用户    [0] 返回\n' "$index" >&2
  choice=$(read_default_choice '请选择管理员用户 [1]：' 1 "$choices $index") || return "$(_ssh_input_status "$?" 1)"
  [[ $choice != 0 ]] || return 1
  if ((choice == index)); then
    read_user_input '新用户名：' user || return "$(_ssh_input_status "$?" 1)"
    access_create_user "$user" >&2 || return "$?"
  else
    user=${users[$((choice - 1))]}
  fi
  printf '%s\n' "$user"
}

access_admin_wizard() {
  local user ssh_mode sudo_mode current choice default=1
  title '管理员方案 1/4：选择管理员用户'
  if access_active; then
    access_status_summary
    local record id status
    id=$(access_admin_setting ACCESS_CHANGE) || { log_err '管理员记录不完整，请 [26] 核对'; return 1; }
    [[ $id =~ ^[0-9]{8}-[0-9]{6}-[0-9]+$ ]] || return 1
    record=$VH_CHANGES/$id
    status=$(cat "$record/status" 2>/dev/null) || { log_err '管理员变更记录缺失，请 [26] 核对'; return 1; }
    if [[ $status == pending ]]; then
      log_warn "迁移 $id 仍在保护期，阶段 $(cat "$record/access-phase" 2>/dev/null || echo '配置中')。请回原窗口完成验证；不能重入或跳过新连接验证。取消/到期后回滚，再进向导会复用已有账号、密码、独立授权和受管凭据。"
      return 1
    fi
    log_info '已有管理员方案；模式切换必须先在 [26] 回滚。可选 [3] 检查当前配置。'
    return 0
  fi
  access_profile_list >/dev/null || { log_err '受管 SSH 状态无法确认，未开始管理员迁移'; return 1; }
  user=$(access_admin_choose_user) || return "$(_ssh_input_status "$?" 0)"
  access_set_user "$user" || return 1
  title "管理员方案 2/4：$user 的 SSH 验证"
  current=$(access_profile_get "$user" 2>/dev/null) || current=''
  case $current in key_totp) default=2 ;; key_password) default=3 ;; key) default=4 ;; esac
  case $current in
    key|key_totp|key_password|key_password_totp) printf '当前：%s；默认保持已有配置。\n' "$(auth_mode_label "$current")" ;;
    '') ;;
    *) printf '当前：%s；不满足管理员密钥要求，将选择新的认证方式。\n' "$(auth_mode_label "$current")" ;;
  esac
  echo '  [1] 密钥 + 密码 + TOTP（默认）    [2] 密钥 + TOTP    [3] 密钥 + 密码    [4] 仅密钥'
  choice=$(read_default_choice "请选择 [$default]：" "$default" '0 1 2 3 4') || return "$(_ssh_input_status "$?" 0)"
  case $choice in 1) ssh_mode=key_password_totp ;; 2) ssh_mode=key_totp ;; 3) ssh_mode=key_password ;; 4) ssh_mode=key ;; *) return 0 ;; esac
  title '管理员方案 3/4：sudo -i 切 root 时验证什么'
  echo '  [1] root 账户口令 + root TOTP（默认；与 SSH 凭据分离；禁止普通用户 su）'
  echo '  [2] 登录用户口令 + 独立 sudo TOTP    [3] 登录用户口令'
  echo '  [4] 高级：无 sudo；唯一 SSH 三因素入口 + su（使用既有系统策略）'
  choice=$(read_default_choice '请选择 [1]：' 1 '0 1 2 3 4') || return "$(_ssh_input_status "$?" 0)"
  case $choice in
    1) sudo_mode=root_totp ;;
    2) sudo_mode=user_totp ;;
    3) sudo_mode=user_password ;;
    4) access_su_setup "$user"; return "$?" ;;
    *) return 0 ;;
  esac
  title '管理员方案 4/4：确认执行'
  echo "用户：$user；SSH：$(auth_mode_label "$ssh_mode")；sudo：$(access_sudo_mode_label "$sudo_mode")"
  echo '依次检查经典 sudo、按需单独授予 sudo、分别绑定 SSH / sudo TOTP。未设密码时先引导设置。'
  echo '保留旧窗口和 VPS 控制台。先在新 SSH 连接中用 sudo -i 验证，再单独确认关闭 root SSH / 限制 AllowUsers，之后再次新建连接验证。'
  echo '取消会回滚本次认证迁移；已完成的软件安装、密码和独立 sudo 授权不会自动撤销，记录见 [26]。'
  [[ $sudo_mode != root_totp ]] || echo 'root 口令模式还会禁止所有非 root 调用者使用 su / su-l（包括切换非 root 账户）；root 口令不得锁定。'
  VH_ASSUME_YES=0 confirm_yes '输入 yes 开始，0 返回' || return "$(_ssh_input_status "$?" 0)"
  access_setup "$user" "$ssh_mode" "$sudo_mode"
}

access_admin_confirm_cutover() {
  local remaining=$((ACCESS_DEADLINE - SECONDS)) answer
  ((remaining > 0)) || return 1
  echo '新 SSH 连接和提权路径已验证。下一步禁止 root SSH。'
  if [[ ${1:-unique} == root-only ]]; then
    echo '本操作不新增唯一用户白名单；其他用户仍遵循既有 SSH 规则。'
  else
    echo "仅允许 $ACCESS_USER 新建 SSH/SFTP 连接；其他用户和自动任务会失去新 SSH 入口。"
  fi
  echo '现有会话保留。取消则回滚本次迁移。'
  read -r -t "$remaining" -p '输入 yes 确认关闭 root SSH，其他输入取消：' answer && [[ ${answer,,} == yes ]]
}

access_admin_verify() {
  local record=$1 user=$2 phase=$3 ssh_mode sudo_mode secret metadata
  for metadata in access-ssh-mode access-sudo-mode access-sudo-secret; do
    access_safe_path "$record/$metadata" && [[ -f $record/$metadata ]] || return 1
  done
  ssh_mode=$(cat "$record/access-ssh-mode") && sudo_mode=$(cat "$record/access-sudo-mode") && secret=$(cat "$record/access-sudo-secret") || return 1
  case $ssh_mode in key|key_password|key_totp|key_password_totp) ;; *) return 1 ;; esac
  case $sudo_mode in root_totp|user_totp|user_password) ;; *) return 1 ;; esac
  [[ $secret == "$ACCESS_SECRETS_DIR/root/sudo-totp" ]] || return 1
  access_profile_verify "$user" "$ssh_mode" "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE" &&
    access_profile_expect "$user" "$ssh_mode" "$ACCESS_KEY_FILE" &&
    access_sudo_verify "$user" "$secret" "$sudo_mode" || return 1
  [[ $phase != final ]] || access_single_expect "$user"
}

access_admin_cutover() (
  exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || return 1
  [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < ACCESS_DEADLINE)) || return 1
  access_admin_whitelist "$ACCESS_USER" "$1" && access_single_expect "$ACCESS_USER" &&
    access_profile_expect "$ACCESS_USER" "$1" "$ACCESS_KEY_FILE" && access_root_ssh_closed && ssh_reload
)

access_setup() (
  local user=$1 ssh_mode=${2:-key_password_totp} sudo_mode=${3:-root_totp}
  local temp_dir keytmp='' ssh_seed='' sudo_seed='' path status=0 original_root root_now setting before after ACCESS_DEADLINE
  local sudo_secret="$ACCESS_SECRETS_DIR/root/sudo-totp"
  if access_single_user >/dev/null 2>&1; then
    log_err '已有无 sudo 的唯一 SSH 用户方案；请先在 [26] 回滚原迁移，再配置管理员方案'
    return 1
  fi
  access_active && { log_err '管理员方案已启用；切换请先 [26] 回滚'; return 1; }
  [[ ! -e $ACCESS_STATE ]] || { log_err '管理员状态文件存在但不能识别，请先在 [26] 核对'; return 1; }
  case $ssh_mode in key|key_password|key_totp|key_password_totp) ;; *) return 1 ;; esac
  case $sudo_mode in root_totp|user_totp|user_password) ;; *) return 1 ;; esac
  access_set_user "$user" || return 1
  access_sudo_ensure_classic || return 1
  if ! access_has_password "$user"; then access_password_change "$user" && access_has_password "$user" || return 1; fi
  if [[ $sudo_mode == root_totp ]] && ! access_has_password root; then
    log_warn '该 sudo 模式必须有未锁定的 root 账户口令。请设置强口令并离线保存，不能锁定 root。'
    access_password_change root && access_has_password root || return 1
    access_set_user "$user" || return 1
  fi
  _access_sudo_context "$user" readonly >/dev/null || return 1
  access_sudo_list_rules "$user" || status=$?
  case $status in
    0) log_info "$user 已有 sudo 授权，跳过重复授权。" ;;
    1) access_grant_sudo "$user" || return "$?" ;;
    *) log_err '无法确认现有 sudo 权限，未继续迁移'; return 1 ;;
  esac
  if [[ $ssh_mode == *_totp || $sudo_mode != user_password ]]; then ga_install && time_synced || return 1; fi
  access_sudo_preflight "$user" "$sudo_mode" readonly && access_profile_preflight "$user" "$ssh_mode" || return 1
  for path in "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE" "$sudo_secret" "$ACCESS_STATE"; do access_safe_path "$path" || return 1; done
  temp_dir=$(mktemp -d) || return 1
  trap 'rm -rf -- "$temp_dir"' EXIT
  if [[ ! -s $ACCESS_KEY_FILE ]]; then
    keytmp="$temp_dir/authorized_keys"
    access_read_public_key "$user" "$keytmp" || return "$?"
  else
    ssh-keygen -lf "$ACCESS_KEY_FILE" || return 1
  fi
  if [[ $ssh_mode == *_totp && ! -f $ACCESS_GA_FILE ]]; then
    echo "绑定 $user 的 SSH 专用 TOTP（不用于 sudo）："
    ssh_seed=$(GA_FILE="$temp_dir/ssh-totp" GA_ACCOUNT="$user-SSH" ga_bind_new) || return "$?"
  fi
  if [[ $sudo_mode != user_password && ! -f $sudo_secret ]]; then
    echo '绑定独立的 root sudo 专用 TOTP（不用于 SSH）：'
    sudo_seed=$(GA_FILE="$temp_dir/sudo-totp" GA_ACCOUNT=root-sudo ga_bind_new) || return "$?"
  fi
  original_root=$(sshd_eff_for root) || return 1
  change_begin "管理员 $user：SSH $ssh_mode / sudo $sudo_mode；验证后唯一入口" sshd || return 1
  if ! { access_profile_track "$user" && access_sudo_track "$sudo_mode" &&
    change_track "$ACCESS_STATE" && change_track "$ACCESS_KEY_FILE" && change_track "$ACCESS_GA_FILE" &&
    change_track "$sudo_secret" && access_record_admin_dependency "$user" &&
    printf 'admin\n' >"$CHG_DIR/access-kind" && printf '%s\n' "$ssh_mode" >"$CHG_DIR/access-ssh-mode" &&
    printf '%s\n' "$sudo_mode" >"$CHG_DIR/access-sudo-mode" && printf '%s\n' "$sudo_secret" >"$CHG_DIR/access-sudo-secret"; }; then
    change_status rolled_back; log_err '无法完整保存配置，未迁移'; return 1
  fi
  ACCESS_DEADLINE=$((SECONDS + GUARD_SECONDS))
  guard_start || return 1
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < ACCESS_DEADLINE)) || exit 1
    install -d -o root -g root -m 755 "$ACCESS_KEYS_DIR" &&
      install -d -o root -g root -m 700 "$ACCESS_SECRETS_DIR" "$ACCESS_SECRETS_DIR/$user" "$ACCESS_SECRETS_DIR/root" &&
      { [[ -z $keytmp ]] || install -o root -g root -m 644 "$keytmp" "$ACCESS_KEY_FILE"; } &&
      { [[ -z $ssh_seed ]] || install -o root -g root -m 600 "$ssh_seed" "$ACCESS_GA_FILE"; } &&
      { [[ -z $sudo_seed ]] || install -o root -g root -m 600 "$sudo_seed" "$sudo_secret"; } &&
      access_sudo_apply "$user" "$sudo_secret" "$sudo_mode" &&
      access_profile_apply "$user" "$ssh_mode" "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE" &&
      kv_set "$ACCESS_STATE" ACCESS_USER "$user" && kv_set "$ACCESS_STATE" ACCESS_CHANGE "$CHG_ID" &&
      kv_set "$ACCESS_STATE" ACCESS_SSH_MODE "$ssh_mode" && kv_set "$ACCESS_STATE" ACCESS_SUDO_MODE "$sudo_mode" &&
      kv_set "$ACCESS_STATE" ACCESS_SUDO_SECRET "$sudo_secret" && access_admin_verify "$CHG_DIR" "$user" login
  ); then guard_abort; return 1; fi
  root_now=$(sshd_eff_for root) || { guard_abort; return 1; }
  for setting in authenticationmethods passwordauthentication pubkeyauthentication kbdinteractiveauthentication permitrootlogin allowusers denyusers; do
    before=$(awk -v key="$setting" '$1 == key { $1=""; sub(/^ /, ""); print }' <<<"$original_root")
    after=$(awk -v key="$setting" '$1 == key { $1=""; sub(/^ /, ""); print }' <<<"$root_now")
    [[ $before == "$after" ]] || { log_err '第一阶段改变了 root SSH 入口，回滚'; guard_abort; return 1; }
  done
  if ssh_reload && access_wait_verify login admin && access_admin_confirm_cutover &&
    access_admin_cutover "$ssh_mode" && access_wait_verify final admin; then :; else
    local rc=$?
    guard_abort
    return "$rc"
  fi
  guard_confirm "$ACCESS_DEADLINE" || return 1
  log_ok "完成：仅 $user 可 SSH；sudo $(access_sudo_mode_label "$sudo_mode")；恢复见 [26] 变更 $CHG_ID。"
  if [[ $sudo_mode == root_totp ]]; then
    echo 'root 口令和 sudo TOTP 恢复码请分别离线保存；禁止锁 root。普通用户 su 已禁用（su / su-l PAM）。'
    echo 'sudo-rs su 是否遵循该 PAM 规则仍须测试机实测，不因配置已生成而宣称已验证。'
  else
    echo '本方案不依赖 root 口令。如需锁定 root 密码，请先确认 VNC / 救援恢复方式，再到 [04] 单独确认；这里不会自动锁定。'
  fi
)

access_admin_check() {
  local user record id status
  access_status_summary
  if user=$(access_user); then
    access_set_user "$user" || return 1
    id=$(access_admin_setting ACCESS_CHANGE) || { log_err '管理员变更编号缺失'; return 1; }
    [[ $id =~ ^[0-9]{8}-[0-9]{6}-[0-9]+$ ]] || { log_err '管理员变更编号无效'; return 1; }
    record="$VH_CHANGES/$id"
    access_safe_path "$record" && access_safe_path "$record/status" && access_safe_path "$record/access-kind" || return 1
    if [[ -f $record/access-kind && $(cat "$record/access-kind") == admin ]]; then
      status=$(cat "$record/status") || return 1
      case $status in applied|confirmed) ;; *) log_err '管理员迁移尚未确认或记录已失效，请先完成原向导或回滚'; return 1 ;; esac
      access_safe_path "$record/access-user" && [[ $(cat "$record/access-user") == "$user" ]] || {
        log_err '管理员状态与记录用户不一致，不能判为校验通过'; return 1;
      }
      local metadata
      for metadata in access-ssh-mode access-sudo-mode access-sudo-secret; do
        access_safe_path "$record/$metadata" && [[ -f $record/$metadata ]] || return 1
      done
      [[ $(cat "$record/access-ssh-mode") == "$(access_admin_ssh_mode)" &&
        $(cat "$record/access-sudo-mode") == "$(access_admin_sudo_mode)" &&
        $(cat "$record/access-sudo-secret") == "$(access_admin_sudo_secret)" ]] || {
        log_err '管理员状态与迁移记录不一致，不能判为校验通过'; return 1;
      }
      access_admin_verify "$record" "$user" final && access_root_ssh_closed || return 1
      log_ok '受管文件、实际 sshd 配置和 sudo 策略一致；以下仍需人工新连接实测：'
      echo "ssh -o ControlMaster=no -o ControlPath=none -p $(cur_ports | head -n1) $user@$(server_ip)"
      echo '在新连接运行 sudo -k -i；核对所选认证因子，另测 root 与其他用户 SSH 被拒。root 口令模式还必须确认普通用户 su 被拒。'
      echo '只读检查不能证明本次认证因子输入正确，也不替代真实新连接验收。'
      return 0
    fi
    if ! access_admin_legacy_state; then
      log_err '新版管理员状态缺少对应迁移记录或记录类型错误，不能判为校验通过；请在 [26] 核对。'
      return 1
    fi
    access_profile_verify "$user" key_password_totp "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE" &&
      access_ssh_expect "$user" && access_sudo_verify "$user" "$ACCESS_GA_FILE" && access_root_ssh_closed || return 1
    log_info '旧版管理员方案只读核对通过，仍须新连接实际验证 SSH 与 sudo。'
    return 0
  fi
  [[ ! -e $ACCESS_STATE ]] || { log_err '管理员状态无法识别，不能判为校验通过'; return 1; }
  log_info '未发现新版管理员方案；请逐用户查看 [03]，在新 SSH 会话实际验证现有认证和 sudo/su。'
}
