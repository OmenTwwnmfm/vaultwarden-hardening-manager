# shellcheck shell=bash
# ---------- 登录密钥 ----------
KEY_LINE=() KEY_FP=() KEY_DESC=()
load_keys() {
  KEY_LINE=() KEY_FP=() KEY_DESC=()
  [[ -f $ROOT_KEYS ]] || return 0
  local n=0 line out tmp
  tmp=$(mktemp) || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    printf '%s\n' "$line" >"$tmp"
    out=$(ssh-keygen -l -f "$tmp" 2>/dev/null) || continue
    KEY_LINE+=("$n")
    KEY_FP+=("$(awk '{ print $2 }' <<<"$out")")
    KEY_DESC+=("$(awk '{ t = $NF; $1 = $2 = $NF = ""; gsub(/^ +| +$/, ""); print t, ($0 == "" ? "（无备注）" : $0) }' <<<"$out")")
  done <"$ROOT_KEYS"
  rm -f -- "$tmp"
}

# 当前会话使用的密钥指纹（从 sshd 日志匹配本次连接的来源 IP 与端口）
session_fp() {
  local a
  read -r -a a <<<"${SSH_CONNECTION:-}"
  [[ -n ${a[1]:-} ]] || return 0
  auth_log 2 | grep -F "Accepted publickey for ${KEY_USER:-root} from ${a[0]} port ${a[1]} " | tail -n1 | grep -Eo 'SHA256:[A-Za-z0-9+/=]+' || true
}

list_keys() {
  load_keys
  if ((${#KEY_FP[@]} == 0)); then
    log_warn "${KEY_USER:-root} 没有可用的登录密钥（$ROOT_KEYS）"
    return 0
  fi
  local i cur mark
  cur=$(session_fp)
  for i in "${!KEY_FP[@]}"; do
    mark=""
    [[ -n $cur && ${KEY_FP[$i]} == "$cur" ]] && mark="  ← 当前会话"
    printf '  [%d] %s  %s%s\n' "$((i + 1))" "${KEY_FP[$i]}" "${KEY_DESC[$i]}" "$mark"
  done
}

add_key() {
  local line tmp fp
  while :; do
    echo "请粘贴一行公钥（以 ssh-ed25519 / ssh-rsa / ecdsa-sha2-* 开头）："
    read_user_input '' line || return "$(_ssh_input_status "$?" 0)"
    if [[ -z $line && ${VH_MENU_MODE:-0} != 1 ]]; then return 0; fi
    tmp=$(mktemp) || return 1
    printf '%s\n' "$line" >"$tmp"
    if fp=$(ssh-keygen -l -f "$tmp" 2>/dev/null | awk '{ print $2 }'); then
      rm -f -- "$tmp"
      break
    fi
    rm -f -- "$tmp"
    log_err "不是有效的公钥，请重新粘贴"
    [[ ${VH_MENU_MODE:-0} == 1 ]] || return 1
  done
  load_keys
  local k
  for k in "${KEY_FP[@]}"; do
    [[ $k == "$fp" ]] && { log_info "该密钥已存在（$fp）"; return 0; }
  done
  VH_ASSUME_YES=0 confirm_yes "添加密钥 $fp 到 ${KEY_USER:-root} 的授权列表？可在 [26] 回滚" || return "$(_ssh_input_status "$?" 0)"
  access_safe_path "$ROOT_KEYS" || return 1
  change_begin "添加 ${KEY_USER:-root} 登录密钥 $fp" || return 1
  change_track "$ROOT_KEYS" || { change_status rolled_back; return 1; }
  if [[ ! -d $(dirname "$ROOT_KEYS") ]] && ! install -d -o root -g root -m "${KEY_DIR_MODE:-700}" "$(dirname "$ROOT_KEYS")"; then
    change_status rolled_back
    return 1
  fi
  if ! { { [[ ! -f $ROOT_KEYS ]] || cat -- "$ROOT_KEYS"; printf '\n%s\n' "$line"; } |
    access_write "$ROOT_KEYS" "${KEY_FILE_MODE:-600}" && change_status applied; }; then
    change_rollback "$CHG_ID"
    return 1
  fi
  log_ok "已添加。建议另开窗口用新密钥登录试一下"
}

del_key() {
  load_keys
  local n i cur choices=0
  ((${#KEY_FP[@]} > 0)) || { log_warn "没有可删除的密钥"; return 0; }
  for ((i = 1; i <= ${#KEY_FP[@]}; i++)); do choices+=" $i"; done
  n=$(read_default_choice "输入要删除的序号: " 0 "$choices") || return "$(_ssh_input_status "$?" 0)"
  [[ $n != 0 ]] || return 0
  i=$((n - 1))
  if ((${#KEY_FP[@]} == 1)); then
    if [[ ${KEY_USER:-root} == "$(access_user 2>/dev/null)" || ${KEY_USER:-root} == "$(access_single_user 2>/dev/null)" ]]; then
      log_err '这是管理员/唯一 SSH 入口的最后一把密钥，删除会切断唯一入口，已拒绝'
      return 1
    fi
    log_err "这是唯一的登录密钥，删除后将无法登录，已拒绝"
    return 1
  fi
  cur=$(session_fp)
  if [[ -z $cur ]]; then
    local login
    login=$(ssh_login_user) || login=''
    if [[ $login == "${KEY_USER:-root}" || ( -n ${SSH_CONNECTION:-} && -z $login ) ]]; then
      log_err '无法确认当前会话密钥指纹，拒绝删除；请从可确认的另一把密钥会话或应急控制台操作'
      return 1
    fi
  fi
  if [[ -n $cur && ${KEY_FP[$i]} == "$cur" ]]; then
    log_err "这是当前会话正在使用的密钥。请先用其他密钥登录，再删除它"
    return 1
  fi
  VH_ASSUME_YES=0 confirm_yes "删除 ${KEY_USER:-root} 的密钥 ${KEY_FP[$i]} ${KEY_DESC[$i]}？影响后续登录，可在 [26] 回滚" || return "$(_ssh_input_status "$?" 0)"
  access_safe_path "$ROOT_KEYS" || return 1
  change_begin "删除 ${KEY_USER:-root} 登录密钥 ${KEY_FP[$i]}" || return 1
  change_track "$ROOT_KEYS" || { change_status rolled_back; return 1; }
  if ! { sed "${KEY_LINE[$i]}d" "$ROOT_KEYS" | access_write "$ROOT_KEYS" "${KEY_FILE_MODE:-600}" && change_status applied; }; then
    change_rollback "$CHG_ID"
    return 1
  fi
  log_ok "已删除（可在 [26] 回滚）"
}

keys_menu() {
  bash "$VH_DIR/vh-access.sh" keys-menu
}

access_keys_menu() (
  local user mode legacy_root=$ROOT_KEYS
  access_profile_list >/dev/null || { log_err '受管 SSH 状态无法确认，未进入密钥修改'; return 1; }
  user=$(access_choose_user) || return "$(_ssh_input_status "$?" 0)"
  access_context "$user" || return 1
  local KEY_USER=$user KEY_FILE_MODE=644 KEY_DIR_MODE=755 ROOT_KEYS=$ACCESS_KEY_FILE
  if [[ $user == root ]] && ! access_profile_get root >/dev/null 2>&1; then
    ROOT_KEYS=$legacy_root
    KEY_FILE_MODE=600 KEY_DIR_MODE=700
  fi
  access_safe_path "$ROOT_KEYS" || return 1
  access_status_user "$user"
  mode=$(access_profile_get "$user" 2>/dev/null) || mode=''
  [[ $user == root || $mode == key* ]] || log_warn '此用户尚未使用受管公钥路径；添加后请在 [08] 配置对应 SSH 登录方式。'
  while true; do
    title "$user 登录密钥（$ROOT_KEYS）"
    list_keys
    echo
    echo "  [1] 添加密钥   [2] 删除密钥   [0] 返回"
    local c rc
    c=$(read_choice "请选择：" '0 1 2') || return "$(_ssh_input_status "$?" 0)"
    rc=0
    case $c in
      1) add_key || rc=$? ;;
      2) del_key || rc=$? ;;
      0) return 0 ;;
    esac
    case $rc in 90 | 91) return "$rc" ;; esac
  done
)
