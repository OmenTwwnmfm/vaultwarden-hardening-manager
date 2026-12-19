#!/usr/bin/env bash
# VPS 安全体检：端口与放行规则、Docker 暴露、SSH、Fail2Ban、系统、1Panel、Vaultwarden
# 检查本身只读；结束后可选择调用相应管理向导处理发现的问题。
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

N_OK=0 N_WARN=0 N_BAD=0
FIX_IDS=() FIX_LABELS=()
chk() { # chk ok|warn|bad 标题 说明 [建议] [操作 ID] [操作名称]
  local tag id
  case $1 in
    ok) tag="${C_G}[正常]${C_0}"; N_OK=$((N_OK + 1)) ;;
    warn) tag="${C_Y}[注意]${C_0}"; N_WARN=$((N_WARN + 1)) ;;
    *) tag="${C_R}[危险]${C_0}"; N_BAD=$((N_BAD + 1)) ;;
  esac
  if [[ ${checkup_refresh:-0} != 1 ]]; then
    printf '  %s %s：%s\n' "$tag" "$2" "$(redact "$3")"
    [[ $1 != ok && -n ${4:-} ]] && printf '         %s→ %s%s\n' "$C_D" "$4" "$C_0"
  fi
  if [[ $1 != ok && -n ${5:-} ]]; then
    for id in "${FIX_IDS[@]}"; do [[ $id != "$5" ]] || return 0; done
    FIX_IDS+=("$5") FIX_LABELS+=("${6:-$2}")
  fi
  return 0
}

public_addr() { [[ $1 == 0.0.0.0 || $1 == '*' || $1 == '[::]' || $1 == :: || $1 == '' ]]; }

# ---------- 端口暴露 ----------
# 防火墙规则由 1Panel 管理，这里只看「监听在所有地址上的端口」在防火墙中是否对所有 IP 放行
check_ports() {
  title "端口暴露"
  local FW_SNAPSHOT=0 FW_BACKEND=''
  local -A FW_DATA=()
  fw_snapshot
  local fw proto addr host port proc listeners open=() limited=() blocked=() unknown=()
  local -A seen=()
  fw=$(fw_type)
  if [[ $fw == none ]]; then
    chk bad "主机防火墙" "未启用，所有监听在所有地址上的端口都对公网开放" "在 1Panel →「主机」→「防火墙」启用，并只放行需要的端口"
  else
    chk ok "主机防火墙" "$(fw_label "$fw") 已启用"
  fi
  command -v ss >/dev/null 2>&1 || return 0
  if ! listeners=$(vh_bounded 5 ss -H -tulpn 2>/dev/null); then
    chk warn "监听端口" "查询失败或超时，无法判断端口暴露" "检查 ss 命令后重新体检"
    return 0
  fi
  while read -r proto addr proc; do
    [[ -n $proto && -n $addr ]] || continue
    host=${addr%:*} port=${addr##*:}
    public_addr "$host" || continue
    proto=${proto/tcp*/tcp} proto=${proto/udp*/udp}
    [[ -z ${seen[$proto/$port]+x} ]] || continue
    seen[$proto/$port]=1
    proc=$(sed -nE 's/.*\(\("([^"]+)".*/\1/p' <<<"$proc")
    case $(port_scope "$port" "$proto") in
      all) open+=("$port/$proto(${proc:-?})") ;;
      limited) limited+=("$port/$proto(${proc:-?})") ;;
      none) blocked+=("$port/$proto") ;;
      *) unknown+=("$port/$proto(${proc:-?})") ;;
    esac
  done < <(awk '{ print $1, $5, $7 }' <<<"$listeners")
  if ((${#open[@]})); then
    chk warn "对所有 IP 开放的端口" "${open[*]}" "逐个确认是否需要对外；面板、数据库等管理端口建议在 1Panel 防火墙中只放行你的 IP"
  elif ((${#unknown[@]})); then
    chk warn "对所有 IP 开放的端口" "已检查的规则中未发现，另有端口的放行范围无法判断"
  else
    chk ok "对所有 IP 开放的端口" "无"
  fi
  ((${#unknown[@]})) && chk warn "放行范围无法判断" "${unknown[*]}" "请核对 [16] 的规则和服务商安全组"
  ((${#limited[@]})) && chk ok "只对指定 IP 放行" "${limited[*]}"
  ((${#blocked[@]})) && chk ok "监听但被防火墙拦截" "${blocked[*]}"
  return 0
}

# ---------- Docker 暴露 ----------
# Docker 发布的端口走 FORWARD 链，不经过 INPUT，所以 ufw / firewalld / 1Panel 的普通放行规则拦不住。
# 1Panel v2 的 Docker 端口访问控制（nft_1panel_docker / 1PANEL_DOCKER）可以拦截，检测到时降为提示。
docker_probe_ports() (
  local directory=$1 address=$2 index worker
  shift 2
  local ports=("$@") workers=()
  trap 'kill "${workers[@]}" 2>/dev/null || true; wait "${workers[@]}" 2>/dev/null || true; rm -rf -- "$directory"; exit 130' INT TERM HUP
  for index in "${!ports[@]}"; do
    (
      if timeout --kill-after=0.1 3 curl -s -o /dev/null -m 3 "http://$address:${ports[$index]}/" 2>/dev/null; then : >"$directory/$index"; fi
    ) &
    workers+=("$!")
    if ((${#workers[@]} == 8)); then
      for worker in "${workers[@]}"; do wait "$worker" || true; done
      workers=()
    fi
  done
  for worker in "${workers[@]}"; do wait "$worker" || true; done
)

check_docker() {
  title "Docker 端口暴露"
  command -v docker >/dev/null 2>&1 || { chk ok "Docker" "未安装"; return 0; }
  local name binds b ip seen guard=0 level=bad listing index probes=''
  local names=() ports=()
  if ! listing=$(vh_docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null); then
    chk warn "Docker" "容器查询失败或超时，无法判断端口暴露" "检查 Docker 服务后重新体检"
    return 0
  fi
  ip=$(vh_bounded 5 hostname -I 2>/dev/null | awk '{ print $1 }')
  if docker_guard_on; then
    guard=1 level=warn
    echo "  已检测到 1Panel 的 Docker 端口访问控制，以下端口是否可达以 1Panel 中的规则为准。"
  fi
  while IFS='|' read -r name binds; do
    seen=" "
    for b in $binds; do
      [[ $b == *'->'* ]] || continue
      local hp=${b%%->*} host port
      host=${hp%:*} port=${hp##*:}
      public_addr "$host" || continue
      # 同一端口的 IPv4 与 IPv6 绑定只报告一次
      [[ $seen == *" $port "* ]] && continue
      seen+="$port "
      names+=("$name") ports+=("$port")
    done
  done < <(sed 's/, / /g' <<<"$listing")
  if [[ -n $ip ]] && ((${#ports[@]})); then
    probes=$(mktemp -d "${TMPDIR:-/tmp}/vhm-docker-probes.XXXXXX") || return 1
    docker_probe_ports "$probes" "$ip" "${ports[@]}" || { rm -rf -- "$probes"; return 1; }
  fi
  for index in "${!ports[@]}"; do
    name=${names[$index]} port=${ports[$index]}
    local proof=""
    [[ -z $probes || ! -f $probes/$index ]] || proof="，本机通过 $ip:$port 实测可访问"
    if ((guard)); then
      chk "$level" "容器 $name" "端口 $port 发布在所有地址上$proof" \
        "不需要直接对外的，在 1Panel →「已安装应用」→ 参数中取消「端口外部访问」，由 OpenResty 反代"
    else
      chk "$level" "容器 $name" "端口 $port 发布在所有地址上$proof；Docker 会绕过主机防火墙，1Panel 防火墙里关掉也拦不住" \
        "在 1Panel →「已安装应用」→ 参数中取消「端口外部访问」，改为只监听 127.0.0.1，由 OpenResty 反代"
    fi
  done
  [[ -z $probes ]] || rm -rf -- "$probes"
  ((${#ports[@]})) || chk ok "容器端口" "没有容器把端口发布在所有地址上"
  return 0
}

# ---------- SSH ----------
check_ssh() {
  title "SSH"
  local SSH_READ_SNAPSHOT=0
  local -A SSH_READ_DATA=()
  ssh_status_snapshot
  local eff root_eff user pa pk prl root_pa root_methods root_pam port mat lgt x11_x_user x11 pep allow_users allow_groups tcp_forwarding
  user=$(access_user) || user=root
  eff=$(sshd_view) || eff=""
  root_eff=$(sshd_eff_for root) || root_eff=""
  if [[ -z $eff ]]; then
    chk warn "SSH 配置" "无法读取 sshd -T" "检查 sshd 配置：sshd -t"
  else
    [[ -n $(sshd_eff) ]] || chk warn "SSH 配置" "sshd -T 失败，以下根据配置文件推算" "运行 [27] 诊断查看原因"
    pa=$(awk '$1 == "passwordauthentication" { print $2 }' <<<"$eff")
    pk=$(awk '$1 == "pubkeyauthentication" { print $2 }' <<<"$eff")
    port=$(awk '$1 == "port" { print $2 }' <<<"$eff" | paste -sd' ')
    if [[ $port == 22 ]]; then chk warn "SSH 端口" "22（默认端口，扫描最多）" "可在 [07] 修改"; else chk ok "SSH 端口" "$port"; fi
    if [[ $pa == yes ]]; then chk bad "$user 的 SSH 密码认证" "已开启" "可在 [08] 选择密钥登录或增加动态口令"; else chk ok "$user 的 SSH 密码认证" "已关闭"; fi
    if [[ $pk == yes ]]; then chk ok "$user 的 SSH 公钥认证" "已开启"; else chk warn "$user 的 SSH 公钥认证" "已关闭" "可在 [08] 选择密钥登录"; fi
    allow_users=$(awk '$1 == "allowusers" { $1=""; sub(/^ /, ""); print }' <<<"$eff" | paste -sd, -)
    allow_groups=$(awk '$1 == "allowgroups" { $1=""; sub(/^ /, ""); print }' <<<"$eff" | paste -sd, -)
    tcp_forwarding=$(awk '$1 == "allowtcpforwarding" { print $2 }' <<<"$eff")
    printf '  SSH 安全基线（%s）：AllowUsers=%s；AllowGroups=%s；AllowTcpForwarding=%s\n' \
      "$user" "${allow_users:-未设置}" "${allow_groups:-未设置}" "${tcp_forwarding:-未读取}"
    if tfa_enabled; then
      chk ok "$user 的 SSH 2FA" "已启用"
    elif tfa_pam_nullok; then
      chk bad "$user 的 SSH 2FA" "PAM 带 nullok，未绑定动态口令也能登录" "在 [08] 重新选择登录方式"
    elif tfa_pam_on; then
      chk bad "$user 的 SSH 2FA" "PAM 已配置但 sshd 未要求 keyboard-interactive" "检查 AuthenticationMethods"
    else
      chk warn "$user 的 SSH 2FA" "未启用" "在 [08] 选择登录方式"
    fi
  fi
  prl=$(awk '$1 == "permitrootlogin" { print $2 }' <<<"$root_eff")
  root_pa=$(awk '$1 == "passwordauthentication" { print $2 }' <<<"$root_eff")
  root_methods=$(awk '$1 == "authenticationmethods" { $1=""; sub(/^ /, ""); print }' <<<"$root_eff")
  root_pam=$(awk '$1 == "usepam" { print $2 }' <<<"$root_eff")
  if [[ -z $prl ]]; then
    chk warn "root 直接登录" "无法读取 root 的生效配置" "检查 sshd 配置：sshd -t"
  elif [[ $prl == no ]]; then
    chk ok "root 直接登录" "已禁止"
  elif [[ $prl == yes && $user == root && $root_pam == yes && $root_methods =~ ^(publickey,)?keyboard-interactive(:pam)?$ ]] && tfa_pam_on; then
    chk ok "root 直接登录" "允许（$prl），但必须通过动态口令"
  elif [[ $prl == yes && $root_pa == yes && ( $root_methods == any || " $root_methods " == *' password '* ) ]]; then
    chk bad "root 直接登录" "允许 root 用密码登录" "在 [08] 改为密钥登录，或增加动态口令"
  else
    chk warn "root 直接登录" "允许（$prl）" "可在 [08] 启用密钥 + 动态口令；长期建议改用普通 sudo 用户登录并设置 PermitRootLogin no，见使用手册「改用普通用户登录」"
  fi
  # 以下几项只在 sshd -T 可用时才有值；读不到就不显示
  mat=$(awk '$1 == "maxauthtries" { print $2 }' <<<"$eff")
  lgt=$(awk '$1 == "logingracetime" { print $2 }' <<<"$eff")
  x11_x_user=$(ssh_login_user || printf '%s\n' "$user")
  x11=$(ssh_x11_value "$x11_x_user") || x11=""
  pep=$(awk '$1 == "permitemptypasswords" { print $2 }' <<<"$eff")
  if [[ $pep == yes ]]; then chk bad "空密码登录" "PermitEmptyPasswords yes" "立即改为 PermitEmptyPasswords no"; fi
  if [[ $mat =~ ^[0-9]+$ ]] && ((mat > 6)); then
    chk warn "MaxAuthTries" "$mat 次" "建议不超过 6，例如在 /etc/ssh/sshd_config 中设置 MaxAuthTries 3"
  fi
  if [[ $lgt =~ ^[0-9]+$ ]] && ((lgt == 0 || lgt > 120)); then
    chk warn "LoginGraceTime" "${lgt} 秒（0 表示不限制）" "建议 30–60 秒，未完成登录的连接会更快被断开"
  fi
  if [[ $x11 == yes ]]; then
    chk warn "X11Forwarding" "已开启（$x11_x_user）" "VPS 通常不需要图形转发" ssh-x11 "关闭 X11 转发"
  fi
  if [[ -f $ROOT_KEYS ]] && [[ $(stat -c %a "$ROOT_KEYS") =~ [0-7][1-7][0-7]$|[0-7][0-7][1-7]$ ]]; then
    chk warn "authorized_keys 权限" "$(stat -c %a "$ROOT_KEYS")" "chmod 600 $ROOT_KEYS"
  fi
  if [[ $(vh_bounded 10 timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; then
    chk ok "时间同步" "已同步"
  else
    chk warn "时间同步" "未同步，动态口令可能校验失败" "timedatectl set-ntp true"
  fi
}

# ---------- Fail2Ban ----------
check_f2b() {
  title "Fail2Ban"
  local status
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    chk warn "Fail2Ban" "未安装" "在 [17] 安装并配置 SSH 防护" fail2ban "安装并配置 Fail2Ban"
  elif ! vh_systemctl is-active --quiet fail2ban; then
    chk bad "Fail2Ban" "已安装但未运行" "在 [17] 检查并应用配置" fail2ban "配置并启动 Fail2Ban"
  elif ! status=$(vh_bounded 5 fail2ban-client status sshd 2>/dev/null); then
    chk warn "Fail2Ban" "运行中，但没有 sshd 防护" "在 [17] 配置" fail2ban "配置 Fail2Ban SSH 防护"
  else
    chk ok "Fail2Ban" "sshd 防护运行中，当前封禁 $(f2b_banned "$status") 个 IP"
  fi
}

# ---------- 系统 ----------
check_system() {
  title "系统"
  local u0 sudoers
  u0=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd | paste -sd' ')
  if [[ -n $u0 ]]; then chk bad "UID 为 0 的账户" "root 以外：$u0" "确认来源，不认识的立即删除"; else chk ok "UID 为 0 的账户" "只有 root"; fi
  sudoers=$({ getent group sudo wheel 2>/dev/null || true; } | awk -F: '{ print $4 }' | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd' ')
  if [[ -n $sudoers ]]; then chk warn "sudo 用户" "$sudoers" "确认都是你认识的账户"; else chk ok "sudo 用户" "无（仅 root）"; fi
  if apt_auto_upgrades && vh_systemctl is-enabled --quiet unattended-upgrades 2>/dev/null; then
    chk ok "自动安全更新" "已启用"
  else
    chk warn "自动安全更新" "未启用" "在 [24] 启用"
  fi
  local bad=() p k want v checked=0
  local -A SYSCTL_VALUES=()
  sysctl_snapshot
  for p in "${SYSCTL_PARAMS[@]}"; do
    want=${p#*=} k=${p%%=*}
    [[ ${SYSCTL_VALUES[$k]+present} ]] || continue
    v=${SYSCTL_VALUES[$k]}
    checked=$((checked + 1))
    [[ $v == "$want" ]] || bad+=("$k=$v")
  done
  if ((${#bad[@]})); then
    chk warn "内核网络参数" "${bad[*]}" "在 [25] 加固" sysctl "应用建议的内核网络参数"
  elif ((checked)); then
    chk ok "内核网络参数" "可读取的参数符合建议值"
  else
    chk warn "内核网络参数" "无法读取参数"
  fi
  if [[ -f /var/run/reboot-required ]]; then chk warn "重启" "有更新需要重启才能生效" "择机重启 VPS"; fi
  local unit target missing=()
  for unit in /etc/systemd/system/vhm-*.service; do
    [[ -f $unit ]] || continue
    target=$(sed -nE 's#^ExecStart=/bin/bash ([^ ]+).*#\1#p' "$unit" | head -n1)
    [[ -z $target || -f $target ]] || missing+=("${unit##*/}")
  done
  if ((${#missing[@]})); then
    chk bad "vhm 后台服务" "${missing[*]} 指向的脚本不存在（项目目录被移动或删除？）" "在项目当前位置运行 sudo bash ./run.sh，进入菜单时会自动修正"
  fi
}

# ---------- 1Panel ----------
check_panel() {
  panel_installed || return 0
  title "1Panel 面板"
  local FW_SNAPSHOT=0 FW_BACKEND=''
  local -A FW_DATA=()
  fw_snapshot
  local url port entrance
  url=$(panel_url)
  if [[ -z $url ]]; then
    chk warn "1Panel" "无法读取 1pctl user-info" "确认 1pctl 可用"
    return 0
  fi
  port=$(panel_port_of "$url")
  entrance=$(panel_entrance_of "$url")
  if panel_active; then chk ok "面板服务" "运行中（$(panel_version || echo 版本未知)）"; else chk warn "面板服务" "未运行" "在 [14] 启动"; fi
  case $(port_scope "${port:-0}") in
    all) chk warn "面板端口" "$port 对所有 IP 放行" "在 1Panel 防火墙中只放行你的 IP，或在「面板设置」→「安全」设置授权 IP" ;;
    limited) chk ok "面板端口" "$port 只对指定 IP 放行" ;;
    none) chk ok "面板端口" "$port（防火墙中没有单独的放行规则）" ;;
    *) chk ok "面板端口" "${port:-?}" ;;
  esac
  [[ $port == 10086 || $port == 8888 ]] && chk warn "面板端口" "$port 是常见默认端口" "在 [11] 修改"
  if [[ -z $entrance ]]; then chk bad "安全入口" "未设置" "1Panel →「面板设置」→「安全」设置安全入口"; else chk ok "安全入口" "已设置"; fi
  if [[ $url == https://* ]]; then chk ok "面板 HTTPS" "已启用"; else chk warn "面板 HTTPS" "未启用，登录密码以明文传输" "1Panel →「面板设置」→「安全」启用面板 SSL"; fi
  echo "  两步验证（MFA）无法自动读取，请在 1Panel →「面板设置」→「安全」确认已开启。"
}

# ---------- Vaultwarden ----------
check_vw() {
  local VW_READ_SNAPSHOT=1 VW_CFG_READY=0
  local -A VW_INSPECT_DATA=() VW_CFG_DATA=()
  title "Vaultwarden"
  if ! load_instance >/dev/null 2>&1; then
    chk warn "实例" "未识别" "运行 [01] 首次配置"
    return 0
  fi
  local VW_ENV_SNAPSHOT VW_ENV_SNAPSHOT_CONTAINER
  if ! vw_env_snapshot; then
    chk warn "容器配置" "查询失败或超时，无法判断 Vaultwarden 设置" "检查 Docker 服务后重新体检"
    return 0
  fi
  echo "  实例：$VW_CONTAINER（$VW_DATA_DIR）"
  local sig domain reason
  sig=$(vw_eff signups_allowed SIGNUPS_ALLOWED true)
  if [[ $sig == false ]]; then chk ok "开放注册" "已关闭"; else chk bad "开放注册" "已开启，任何人都能注册" "在 [20] 关闭" vw-signups "关闭开放注册"; fi
  case $(vw_admin_state) in
    off) chk ok "后台 /admin" "已关闭" ;;
    argon2) chk warn "后台 /admin" "已开启（argon2 哈希令牌）" "不用时在 [21] 关闭，或在 OpenResty 中限制 /admin 的来源 IP" vw-admin "关闭后台 /admin" ;;
    plain) chk bad "后台 /admin" "已开启，令牌为明文保存" "在 [21] 关闭或更换为 argon2 哈希令牌" vw-admin "关闭后台 /admin" ;;
    notoken) chk bad "后台 /admin" "免令牌访问（DISABLE_ADMIN_TOKEN=true）" "在 [21] 关闭或设置令牌" vw-admin "关闭后台 /admin" ;;
  esac
  domain=$(vw_eff domain DOMAIN "")
  if vw_domain_validate "$domain" >/dev/null 2>&1; then
    chk ok "DOMAIN" "$domain"
  else
    if [[ -n $domain ]]; then reason="不是有效的 HTTPS 地址"; else reason="未设置"; fi
    chk bad "DOMAIN" "$reason" "使用已配好 HTTPS 的 Vaultwarden 公开地址" vw-domain "设置 DOMAIN"
  fi
  local loose=() p m
  while IFS= read -r p; do
    m=$(stat -c '%a' -- "$p" 2>/dev/null) || continue
    [[ $m =~ ^[0-7]{1,4}$ ]] || continue
    (((8#$m & 8#077) != 0)) && loose+=("${p#"$VW_DATA_DIR"/}:$m")
  done < <(vw_sensitive_paths)
  if ((${#loose[@]})); then chk warn "数据目录权限" "同组或其他用户可能访问：${loose[*]}" "使用体检后的按项处理或在 [23] 收紧权限" vw-permissions "收紧数据目录权限"; else chk ok "数据目录权限" "同组和其他用户无权限"; fi
  if vbm_installed; then
    local res st when
    res=/var/lib/vaultwarden-backup/last-result.env
    st=$(conf_get STATUS "$res" 2>/dev/null || true)
    when=$(conf_get FINISHED_AT "$res" 2>/dev/null || true)
    case $st in
      success) chk ok "备份（vbm）" "最近一次成功：${when:-?}" ;;
      "") chk warn "备份（vbm）" "已安装，但没有备份记录" "在 vbm 中执行一次备份" ;;
      *) chk bad "备份（vbm）" "最近一次 $st：${when:-?}" "在 vbm 中查看备份日志" ;;
    esac
  elif vbm_uninstalled; then
    chk bad "备份（vbm）" "未安装 vaultwarden-backup-manager" "安装 vbm 并配置自动备份"
  else
    chk bad "备份（vbm）" "vbm 安装不完整" "检查 vbm 配置和备份脚本"
  fi
}

summary() {
  echo
  printf '体检完成：%s正常 %d%s · %s注意 %d%s · %s危险 %d%s\n' "$C_G" "$N_OK" "$C_0" "$C_Y" "$N_WARN" "$C_0" "$C_R" "$N_BAD" "$C_0"
  echo "本工具只做本机检查，无法证明公网实际可达性；云服务器还要核对服务商控制台的安全组。"
}

checkup_actions() {
  local choice i choices rc action
  ((${#FIX_IDS[@]})) || return 0
  echo
  if [[ ${VH_MENU_MODE:-0} == 1 ]]; then
    choice=$(read_choice '打开按项处理菜单？输入 y / yes 打开，0 返回管理台：' 'y Y yes Yes YES 0') || return "$(input_exit_status "$?" 0)"
  else
    choice=$(read_default_choice '打开按项处理菜单？[y/N] ' n 'y Y yes Yes YES n N no No NO') || return 0
  fi
  [[ ${choice,,} == y || ${choice,,} == yes ]] || return 0
  while ((${#FIX_IDS[@]})); do
    echo
    echo '可处理项目：'
    choices=0
    for i in "${!FIX_IDS[@]}"; do
      printf '  [%d] %s\n' "$((i + 1))" "${FIX_LABELS[$i]}"
      choices+=" $((i + 1))"
    done
    echo '  [0] 返回管理台'
    if [[ ${VH_MENU_MODE:-0} == 1 ]]; then
      choice=$(read_choice '请选择要处理的项目（0 返回管理台）：' "$choices 0") || return "$(input_exit_status "$?" 0)"
    else
      choice=$(read_default_choice '请选择要处理的项目：[0] ' 0 "$choices") || return 0
    fi
    [[ $choice == 0 ]] && return 0
    rc=0
    action=${FIX_IDS[$((choice - 1))]}
    run_checkup_action "$action" || rc=$?
    case $rc in
      90|91) return "$rc" ;;
    esac
    refresh_checkup_actions "$action" || return 1
  done
  log_info '没有其他可在此菜单处理的项目。'
}

run_checkup_action() {
  case $1 in
    ssh-x11) bash "$VH_DIR/vh-ssh.sh" x11-off ;;
    fail2ban) bash "$VH_DIR/vh-fail2ban.sh" setup ;;
    sysctl) bash "$VH_DIR/vh-system.sh" sysctl ;;
    vw-signups) bash "$VH_DIR/vh-vaultwarden.sh" signups-off ;;
    vw-admin) bash "$VH_DIR/vh-vaultwarden.sh" admin-off ;;
    vw-domain) bash "$VH_DIR/vh-vaultwarden.sh" domain-set ;;
    vw-permissions) bash "$VH_DIR/vh-vaultwarden.sh" permissions ;;
  esac
}

refresh_checkup_actions() {
  local checkup_refresh=1 N_OK=0 N_WARN=0 N_BAD=0 function index position=-1
  local old_ids=("${FIX_IDS[@]}") old_labels=("${FIX_LABELS[@]}") retained_ids=() retained_labels=()
  case ${1:-} in
    ssh-x11) function=check_ssh ;;
    fail2ban) function=check_f2b ;;
    sysctl) function=check_system ;;
    vw-signups | vw-admin | vw-domain | vw-permissions) function=check_vw ;;
    *) return 1 ;;
  esac
  for index in "${!old_ids[@]}"; do
    case $function:${old_ids[$index]} in
      check_ssh:ssh-* | check_f2b:fail2ban | check_system:sysctl | check_vw:vw-*)
        ((position >= 0)) || position=${#retained_ids[@]}
        ;;
      *) retained_ids+=("${old_ids[$index]}"); retained_labels+=("${old_labels[$index]}") ;;
    esac
  done
  ((position >= 0)) || position=${#retained_ids[@]}
  FIX_IDS=() FIX_LABELS=()
  if ! "$function" >/dev/null; then
    FIX_IDS=("${old_ids[@]}") FIX_LABELS=("${old_labels[@]}")
    log_err '修复后复查失败，请重新运行体检'
    return 1
  fi
  FIX_IDS=("${retained_ids[@]:0:position}" "${FIX_IDS[@]}" "${retained_ids[@]:position}")
  FIX_LABELS=("${retained_labels[@]:0:position}" "${FIX_LABELS[@]}" "${retained_labels[@]:position}")
}

CHECKUP_STAGES=(ports docker ssh fail2ban system panel vaultwarden)
CHECKUP_FUNCTIONS=(check_ports check_docker check_ssh check_f2b check_system check_panel check_vw)

checkup_parallel() (
  local workspace stage_index stage worker result=0 worker_status=0
  local -a workers=()
  workspace=$(mktemp -d "${TMPDIR:-/tmp}/vhm-checkup.XXXXXX") || return 1
  trap 'rm -rf -- "$workspace"' EXIT
  trap 'kill "${workers[@]}" 2>/dev/null || true; wait "${workers[@]}" 2>/dev/null || true; rm -rf -- "$CHECKUP_RESULT"; exit 130' INT TERM HUP
  for stage_index in "${!CHECKUP_STAGES[@]}"; do
    stage=${CHECKUP_STAGES[$stage_index]}
    (
      N_OK=0 N_WARN=0 N_BAD=0 FIX_IDS=() FIX_LABELS=()
      vh_measure "$stage" "${CHECKUP_FUNCTIONS[$stage_index]}" || exit "$?"
      printf '%d\t%d\t%d\n' "$N_OK" "$N_WARN" "$N_BAD" >"$workspace/$stage.counts"
      if ((${#FIX_IDS[@]})); then
        printf '%s\0' "${FIX_IDS[@]}" >"$workspace/$stage.ids"
        printf '%s\0' "${FIX_LABELS[@]}" >"$workspace/$stage.labels"
      fi
    ) >"$workspace/$stage.out" 2>"$workspace/$stage.err" &
    workers+=("$!")
  done
  for worker in "${workers[@]}"; do
    worker_status=0
    wait "$worker" || worker_status=$?
    ((worker_status == 0)) || result=1
  done
  for stage in "${CHECKUP_STAGES[@]}"; do
    cat -- "$workspace/$stage.out"
    cat -- "$workspace/$stage.err" >&2
    [[ -f $workspace/$stage.counts ]] || { result=1; continue; }
    cat -- "$workspace/$stage.counts" >>"$CHECKUP_RESULT/counts"
    [[ ! -f $workspace/$stage.ids ]] || cat -- "$workspace/$stage.ids" >>"$CHECKUP_RESULT/ids"
    [[ ! -f $workspace/$stage.labels ]] || cat -- "$workspace/$stage.labels" >>"$CHECKUP_RESULT/labels"
  done
  return "$result"
)

full_checkup() {
  N_OK=0 N_WARN=0 N_BAD=0 FIX_IDS=() FIX_LABELS=()
  local stage_index result=0 ok warn bad fix_index existing duplicate serial=${VHM_CHECKUP_SERIAL:-auto} processors
  local CHECKUP_RESULT
  local -a collected_ids=() collected_labels=()
  if [[ $serial == auto ]]; then
    processors=$(vh_bounded 5 nproc 2>/dev/null) || processors=1
    if [[ $processors =~ ^[0-9]+$ ]] && ((processors > 1)); then serial=0; else serial=1; fi
  fi
  if [[ $serial == 1 ]]; then
    for stage_index in "${!CHECKUP_STAGES[@]}"; do
      vh_measure "${CHECKUP_STAGES[$stage_index]}" "${CHECKUP_FUNCTIONS[$stage_index]}" || result=1
    done
  else
    CHECKUP_RESULT=$(mktemp -d "${TMPDIR:-/tmp}/vhm-checkup-result.XXXXXX") || return 1
    checkup_parallel || result=$?
    if [[ -f $CHECKUP_RESULT/counts ]]; then
      while IFS=$'\t' read -r ok warn bad; do
        N_OK=$((N_OK + ok)) N_WARN=$((N_WARN + warn)) N_BAD=$((N_BAD + bad))
      done <"$CHECKUP_RESULT/counts"
    fi
    [[ ! -f $CHECKUP_RESULT/ids ]] || mapfile -d '' -t collected_ids <"$CHECKUP_RESULT/ids"
    [[ ! -f $CHECKUP_RESULT/labels ]] || mapfile -d '' -t collected_labels <"$CHECKUP_RESULT/labels"
    rm -rf -- "$CHECKUP_RESULT"
    for fix_index in "${!collected_ids[@]}"; do
      duplicate=0
      for existing in "${FIX_IDS[@]}"; do
        [[ $existing != "${collected_ids[$fix_index]}" ]] || duplicate=1
      done
      if ((duplicate == 0)); then
        FIX_IDS+=("${collected_ids[$fix_index]}") FIX_LABELS+=("${collected_labels[$fix_index]}")
      fi
    done
  fi
  ((result == 0)) || { log_err '体检阶段异常退出，请重新运行体检'; return "$result"; }
  summary
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case ${1:-full} in
    full) full_checkup ;;
    interactive) need_root; full_checkup && checkup_actions ;;
    ports) check_ports ;;
    docker) check_docker ;;
    ssh) check_ssh ;;
    *) die "未知参数：$1" ;;
  esac
fi
