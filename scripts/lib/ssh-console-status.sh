# shellcheck shell=bash
# shellcheck disable=SC2034
# ---------- 状态 ----------
show_status() {
  title "SSH 状态"
  local SSH_READ_SNAPSHOT=0
  local -A SSH_READ_DATA=()
  ssh_status_snapshot
  access_status_summary
  local eff root_eff prl user single_user
  single_user=$(access_single_user 2>/dev/null) || single_user=''
  user=$(access_user) || user=${single_user:-root}
  eff=$(sshd_view) || eff=""
  if [[ -z $eff ]]; then
    log_err "无法读取 sshd 生效配置（$SSHD_BIN -T 失败）：$(sshd_eff_err)"
    return 1
  fi
  if [[ -z $(sshd_eff) ]]; then
    log_warn "$SSHD_BIN -T 失败（$(sshd_eff_err)），以下根据配置文件推算，可能与实际生效值有出入"
  fi
  root_eff=$(sshd_eff_for root) || root_eff=""
  prl=$(awk '$1 == "permitrootlogin" { print $2 }' <<<"$root_eff")
  get() { awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print }' <<<"$eff" | paste -sd' '; }
  printf '  %-22s %s\n' "监听端口" "$(get port)"
  printf '  %-22s %s\n' "root 登录许可" "${prl:-未知（无法读取 root 的生效配置）}"
  printf '  %-22s %s\n' "认证账号" "$user"
  printf '  %-22s %s\n' "密码认证" "$(get passwordauthentication)"
  printf '  %-22s %s\n' "公钥认证" "$(get pubkeyauthentication)"
  printf '  %-22s %s\n' "键盘交互认证" "$(get kbdinteractiveauthentication)"
  printf '  %-22s %s\n' "认证组合" "$(get authenticationmethods)"
  if tfa_enabled; then
    printf '  %-22s %s\n' "2FA" "已启用（$(auth_mode_label "$(ssh_auth_mode)")）"
  elif tfa_pam_nullok; then
    printf '  %-22s %s\n' "2FA" "PAM 带 nullok：未绑定动态口令也能登录，不算真正启用"
  elif tfa_pam_on; then
    printf '  %-22s %s\n' "2FA" "PAM 已配置但 sshd 未要求，未生效"
  else
    printf '  %-22s %s\n' "2FA" "未启用"
  fi
  if [[ -n $single_user ]] && ! access_active; then
    printf '  %-22s %s\n' "唯一 SSH 入口" "$single_user（密钥 + 账户密码 + TOTP）"
    printf '  %-22s %s\n' "提权方式" 'su - root 或 su - 管理员，验证目标账户密码'
    printf '  %-22s %s\n' "sudo" '此方案不授予 sudo；当前授权须以系统实际策略为准'
  elif [[ $user != root ]]; then
    printf '  %-22s %s\n' "普通管理员" "$user（$(auth_mode_label "$(access_admin_ssh_mode)")）"
    printf '  %-22s %s\n' "动态口令绑定" "$([[ -f $ACCESS_SECRETS_DIR/$user/totp ]] && echo 已绑定 || echo 缺失)"
    printf '  %-22s %s\n' "sudo（记录模式）" "$(access_sudo_mode_label "$(access_admin_sudo_mode)")；实效核对见前述摘要"
  else
    local root_mode root_totp=$GA_FILE root_key_file=$ROOT_KEYS
    if root_mode=$(access_profile_get root 2>/dev/null); then
      root_totp="$ACCESS_SECRETS_DIR/root/totp"
      root_key_file="$ACCESS_KEYS_DIR/root"
    fi
    if [[ -f $root_totp && ( -z $root_mode || $root_mode == *_totp ) ]]; then
      printf '  %-22s %s\n' "root 2FA 绑定" "已绑定（应急码剩余 $(grep -cE '^[0-9]{8}$' "$root_totp")）"
    else
      printf '  %-22s %s\n' "root 2FA 绑定" "未启用绑定"
    fi
    if [[ -z $root_mode || $root_mode == key* ]]; then
      ROOT_KEYS=$root_key_file load_keys
    else
      KEY_FP=()
    fi
    printf '  %-22s %s\n' "root 授权密钥" "${#KEY_FP[@]} 个"
  fi
  printf '  %-22s %s\n' "时间同步" "$(time_synced && echo 已同步 || echo 未同步（动态口令会失败）)"
  [[ -f $SSHD_DROPIN ]] && printf '  %-22s %s\n' "vhm 配置文件" "$SSHD_DROPIN"
  if [[ -f $(access_profile_state) ]]; then
    echo
    echo '独立用户登录方式（[08] 修改）：'
    local profile_user profile_mode
    while IFS=$'\t' read -r profile_user profile_mode; do
      [[ -n $profile_user ]] && access_status_user "$profile_user"
    done < <(access_profile_list)
  fi
  echo
  echo "当前登录会话："
  who 2>/dev/null | sed 's/^/  /'
  if [[ -d /opt/1panel ]]; then
    echo
    log_info "SSH 由 vhm 管理时，1Panel「SSH 管理」页面显示的值可能与实际生效值不一致，以这里为准"
  fi
}

time_synced() { [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; }

# ---------- 登录记录 ----------
auth_log() { # auth_log 天数：输出 sshd 日志行
  local days=${1:-7}
  if command -v journalctl >/dev/null 2>&1 && journalctl -q --no-pager -n1 -t sshd -t sshd-session >/dev/null 2>&1; then
    journalctl -q --no-pager -o short-iso -t sshd -t sshd-session --since "-${days}d" 2>/dev/null
  else
    cat /var/log/auth.log /var/log/secure 2>/dev/null | grep -E 'sshd(-session)?\['
  fi
}

show_logins() {
  local days log
  days=$(read_default_validated "统计最近多少天（1–365）" 7 valid_login_days '请输入 1–365 之间的天数') || return "$(_ssh_input_status "$?" 0)"
  days=$((10#$days))
  log=$(auth_log "$days") || log=""
  title "最近 $days 天成功登录（最多 15 条）"
  grep -E 'Accepted (publickey|password|keyboard-interactive/pam)' <<<"$log" |
    sed -nE 's/^([^ ]+).*Accepted ([^ ]+) for ([^ ]+) from ([^ ]+) port.*/  \1  \3  \4  \2/p' | tail -n 15 || true
  title "失败来源 IP 排行（最多 15 个）"
  grep -E 'Failed (password|publickey|keyboard-interactive)|Invalid user|authentication failure|Connection closed by (authenticating|invalid) user|maximum authentication attempts' <<<"$log" |
    grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]*:[0-9a-f:]+:[0-9a-f]+' | sort | uniq -c | sort -rn |
    awk 'NR <= 15 { printf "  %6d 次  %s\n", $1, $2 }' || true
  echo
  echo "提示：经常成功登录的固定 IP 可以加入 Fail2Ban 白名单（[17]）。"
}

valid_login_days() { [[ $1 =~ ^[0-9]{1,3}$ ]] && ((10#$1 >= 1 && 10#$1 <= 365)); }
