# shellcheck shell=bash
# drop-in 文件 00-vhm.conf：sshd 对同一配置项取第一个值，00 前缀保证优先于其他 drop-in
dropin_del() {
  [[ -f $SSHD_DROPIN ]] || return 0
  local k tmp rc=0
  tmp=$(mktemp) || return 1
  cp -- "$SSHD_DROPIN" "$tmp" || { rm -f -- "$tmp"; return 1; }
  for k in "$@"; do
    sed -i -E "/^[[:space:]]*${k}([[:space:]=]|$)/Id" "$tmp" || { rm -f -- "$tmp"; return 1; }
  done
  install -m 600 -- "$tmp" "$SSHD_DROPIN" || rc=1
  rm -f -- "$tmp"
  return "$rc"
}
dropin_add() {
  local dir
  dir=$(dirname "$SSHD_DROPIN")
  [[ -d $dir ]] || install -d -m 755 -- "$dir" || return 1
  [[ -f $SSHD_DROPIN ]] || printf '# 由 vhm 管理，请勿手动修改；可在 vhm [26] 中回滚\n' >"$SSHD_DROPIN" || return 1
  printf '%s %s\n' "$1" "$2" >>"$SSHD_DROPIN" || return 1
  chmod 600 "$SSHD_DROPIN"
}
dropin_set() { dropin_del "$1" && dropin_add "$1" "$2"; }

# 确保主配置包含 drop-in 目录（Debian 11+/Ubuntu 20.04+ 默认已有）
has_dropin_include() {
  local d
  d=$(dirname "$SSHD_DROPIN")
  grep -Eq "^[[:space:]]*Include[[:space:]]+$d/\*\.conf" "$SSHD_CONFIG"
}
ensure_include() {
  has_dropin_include || sed -i "1i Include $(dirname "$SSHD_DROPIN")/*.conf" "$SSHD_CONFIG"
}

expect_eff() { # expect_eff 配置项（小写） 期望值
  local v eff
  eff=$(sshd_eff) || eff=""
  [[ -n $eff ]] || { log_err "无法读取 sshd 生效配置（$SSHD_BIN -T 失败）：$(sshd_eff_err)"; return 1; }
  v=$(awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print }' <<<"$eff")
  [[ $v == "$2" ]] && return 0
  log_err "生效值不符：$1 = ${v:-空}（期望 $2）。可能被 $SSHD_CONFIG 或其他 drop-in 覆盖"
  return 1
}

# 保护已启用；重载 SSH 并等待用户测试，失败或未同意均回滚。
test_ssh_change() {
  if ! ssh_reload; then
    log_err "重载 SSH 服务失败，正在回滚"
    guard_abort
    return 1
  fi
  guard_wait_confirm "$1"
}

# ---------- 端口 ----------
# 防火墙放行检查（port_allowed / wait_port_allowed）在 vh-common.sh 中，与 1Panel 面板端口共用
socket_needs_port_sync() { # Ubuntu 22.10+ 的 ssh.socket：没有 sshd-socket-generator 时由 vhm 写 ListenStream
  ssh_socket_used || return 1
  local generator
  for generator in /usr/lib/systemd/system-generators/sshd-socket-generator /lib/systemd/system-generators/sshd-socket-generator; do
    [[ -x $generator ]] && return 1
  done
  return 0
}

socket_sync_ports() {
  local port dir
  dir=$(dirname "$SSH_SOCKET_DROPIN")
  [[ -d $dir ]] || install -d -m 755 -- "$dir" || return 1
  {
    echo "# 由 vhm 管理"
    echo "[Socket]"
    echo "ListenStream="
    for port in "$@"; do echo "ListenStream=$port"; done
  } >"$SSH_SOCKET_DROPIN"
}

set_ports() { # set_ports 是否写入 socket 配置 端口...
  local sync_socket=$1
  shift
  local p
  dropin_del Port || return 1
  for p in "$@"; do dropin_add Port "$p" || return 1; done
  sed -i -E "s/^([[:space:]]*Port[[:space:]=].*)$/${PAM_MARK}\1/I" "$SSHD_CONFIG" || return 1
  ((sync_socket == 0)) || socket_sync_ports "$@"
}

effective_ports() {
  local eff ports
  eff=$(sshd_eff) || return 1
  ports=$(awk '$1 == "port" { print $2 }' <<<"$eff" | sort -un) || return 1
  [[ -n $ports ]] && printf '%s\n' "$ports"
}

expect_ports() {
  local want actual
  want=$(printf '%s\n' "$@" | sort -un) || return 1
  actual=$(effective_ports) || { log_err "无法通过 sshd -T 核对 SSH 生效端口：$(sshd_eff_err)"; return 1; }
  [[ $actual == "$want" ]] && return 0
  log_err "SSH 生效端口为 ${actual//$'\n'/, }，期望 ${want//$'\n'/, }。请检查其他 sshd 配置中的 Port 指令"
  return 1
}

change_port() {
  local cur new p others current_ports sync_socket=0 sync_f2b=0 firewall_backend
  local hooks=(sshd)
  title "修改 SSH 端口"
  current_ports=$(effective_ports) || { log_err "无法读取当前 SSH 生效端口：$(sshd_eff_err)"; return 1; }
  mapfile -t cur <<<"$current_ports"
  echo "当前端口：${cur[*]}"
  while :; do
    read_user_input "新端口（1024-65535）: " new || return "$(_ssh_input_status "$?" 0)"
    if [[ -z $new && ${VH_MENU_MODE:-0} != 1 ]]; then return 0; fi
    if [[ ! $new =~ ^[0-9]{1,5}$ ]] || ((10#$new < 1024 || 10#$new > 65535)); then
      log_err "端口需在 1024-65535 之间，请重新输入"
      continue
    fi
    new=$((10#$new))
    for p in "${cur[@]}"; do [[ $p == "$new" ]] && { log_info "端口未变化"; return 0; }; done
    if [[ -n $(ss -ltnH "sport = :$new" 2>/dev/null) ]]; then
      log_err "端口 $new 已被其他程序占用，请重新输入"
      continue
    fi
    break
  done
  others=$(grep -lisE '^[[:space:]]*Port[[:space:]=]' "$(dirname "$SSHD_DROPIN")"/*.conf 2>/dev/null | grep -vF "$SSHD_DROPIN" || true)
  [[ -n $others ]] && log_warn "以下文件也设置了 Port；如果旧端口不能关闭，本次会回滚：$others"
  firewall_backend=$(fw_type)
  case $firewall_backend in
    1panel-iptables|ufw)
      echo "将自动向 $(fw_label "$firewall_backend") 放通 $new/tcp（所有来源；受云安全组和其他前置规则限制）。"
      echo '仅撤销本次新建的带标记规则；SSH、socket 与 Fail2Ban 配置使用同一记录回滚。'
      ;;
    nftables|1panel-nftables)
      log_warn "nftables 只读，请先按实际表/链手动放通 tcp dport $new，例如 nft insert rule inet <表> <input链> tcp dport $new accept；不要照抄表名。"
      VH_ASSUME_YES=0 confirm_yes '已在真实 nftables input 链和云安全组放通新端口？手动规则不能由本记录回滚' || return "$(_ssh_input_status "$?" 0)"
      ;;
    none)
      VH_ASSUME_YES=0 confirm_yes '未识别活动主机防火墙；已人工核对本机规则及云安全组允许新端口？' || return "$(_ssh_input_status "$?" 0)"
      ;;
    *)
      log_warn "$(fw_label "$firewall_backend") 不支持自动写入；请人工放通，vhm 不会声称已放通。"
      wait_port_allowed "$new" || return "$(_ssh_input_status "$?" 0)"
      ;;
  esac
  echo
  echo "步骤：先同时监听 ${cur[*]} 和 $new → 你用新端口登录确认 → 关闭旧端口。"
  [[ -f $F2B_JAIL ]] && echo "Fail2Ban 的 SSH 防护会自动同步到端口 $new。"
  VH_ASSUME_YES=0 confirm_yes "确认把 SSH 端口改为 $new，并执行上述防火墙动作？保留旧窗口和应急控制台" || return "$(_ssh_input_status "$?" 0)"

  if [[ -f $F2B_JAIL ]]; then hooks+=(fail2ban); sync_f2b=1; fi
  case $firewall_backend in 1panel-iptables|ufw) hooks=(firewall "${hooks[@]}") ;; esac
  if socket_needs_port_sync; then sync_socket=1; fi
  change_begin "SSH 端口 ${cur[*]} → $new" "${hooks[@]}" || return 1
  if ! { change_track "$SSHD_CONFIG" && change_track "$SSHD_DROPIN" &&
    { ((sync_socket == 0)) || change_track "$SSH_SOCKET_DROPIN"; } &&
    { ((sync_f2b == 0)) || change_track "$F2B_JAIL"; }; }; then
    log_err "无法保存修改前的配置，未修改 SSH 配置"
    change_status rolled_back
    return 1
  fi
  guard_start || return 1
  case $firewall_backend in
    1panel-iptables|ufw)
      if ! bash "$VH_DIR/vh-firewall.sh" ssh-open "$CHG_DIR" "$new" "$firewall_backend"; then
        log_err '放通失败，未修改 sshd 端口，正在撤销本次规则'
        guard_abort
        return 1
      fi
      ;;
  esac
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] || exit 1
    ensure_include && set_ports "$sync_socket" "${cur[@]}" "$new" && expect_ports "${cur[@]}" "$new"
  ); then
    guard_abort
    return 1
  fi
  test_ssh_change "$(test_cmd "$new")" || return "$?"

  # 第二步：关闭旧端口
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] || exit 1
    set_ports "$sync_socket" "$new" && expect_ports "$new" && ssh_reload || exit 1
    if ((sync_f2b)); then
      sed -i -E "s/^[[:space:]]*port[[:space:]]*=.*/port = $new/" "$F2B_JAIL" && f2b_reload || exit 1
    fi
  ); then
    log_err '关闭旧端口或 Fail2Ban 同步失败，正在回滚 SSH 和本次防火墙规则'
    guard_abort
    return 1
  fi
  guard_confirm || return 1
  log_ok "SSH 端口已改为 $new。旧端口防火墙规则默认保留；回滚见 [26]。"
  if VH_ASSUME_YES=0 confirm_yes '现在到防火墙管理检查并选择删除旧端口规则？此操作单独确认/记录，不会自动删除原规则'; then
    bash "$VH_DIR/vh-firewall.sh" menu
  fi
  return 0
}

disable_x11_forwarding() {
  local current user test_user port host root_eff
  local -a connection
  title "关闭 SSH X11 转发"
  user=$(ssh_login_user || access_user || echo root)
  current=$(ssh_x11_value "$user") || current=""
  if [[ $current == no ]]; then
    log_ok "$user 的 X11Forwarding 已关闭"
    return 0
  fi
  if [[ $current != yes ]]; then
    log_err "无法确认 $user 的 X11Forwarding 生效值，未修改 SSH 配置"
    return 1
  fi
  test_user=$user
  if [[ $user == root ]]; then
    root_eff=$(sshd_eff_for root) || return 1
    if grep -Fxq 'permitrootlogin no' <<<"$root_eff"; then
      test_user=$(access_user) || { log_err "root 已禁止新登录，请从可登录 SSH 的普通管理员会话中操作"; return 1; }
    fi
  fi
  read -r -a connection <<<"${SSH_CONNECTION:-}"
  port=${connection[3]:-$(cur_ports | head -n1)}
  host=$(server_ip)
  if [[ ! $port =~ ^[0-9]{1,5}$ || ! $host =~ ^[0-9a-fA-F:.]+$ ]] || ((10#$port < 1 || 10#$port > 65535)); then
    log_err "无法确定用于验证的新 SSH 连接地址，请从 SSH 会话中操作"
    return 1
  fi
  echo "$user 当前生效值：$current"
  echo "将在 vhm 的全局 SSH 配置中设置 X11Forwarding no，核对 $user 的生效值；其他 Match 规则可以单独设定。"
  confirm_yes "关闭 X11 转发？修改后需在新的 SSH 窗口验证登录" || return "$(_ssh_input_status "$?" 0)"
  change_begin "关闭 SSH X11 转发" sshd
  if ! change_track "$SSHD_CONFIG" || ! change_track "$SSHD_DROPIN"; then
    log_err "无法保存修改前的 SSH 配置，未修改"
    change_status rolled_back
    return 1
  fi
  guard_start || return 1
  if ! { ensure_include && dropin_set X11Forwarding no && [[ $(ssh_x11_value "$user") == no ]]; }; then
    log_err "无法安全设置 X11Forwarding，正在恢复"
    guard_abort
    return 1
  fi
  test_ssh_change "ssh -o ControlMaster=no -o ControlPath=none -p $port $test_user@$host" || return "$?"
  guard_confirm || return 1
  log_ok "X11 转发已关闭（变更 $CHG_ID，可在 [26] 回滚）"
}
