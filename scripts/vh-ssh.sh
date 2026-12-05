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

PAM_GA_LINE='auth required pam_google_authenticator.so'
PAM_MARK='#vhm# '
GA_ISSUER=VPS-SSH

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

# 终端二维码：优先用 qrencode 命令；没有时通过 ctypes 直接调用 libqrencode
# （安装 libpam-google-authenticator 时会一并安装 libqrencode4）。内容经环境变量传入，不出现在命令行
QR_PY=$(
  cat <<'PY'
import ctypes, ctypes.util, os, sys
text = os.environ["VH_QR_TEXT"].encode()
lib = None
for cand in [ctypes.util.find_library("qrencode"), "libqrencode.so.4", "libqrencode.so.3", "libqrencode.so"]:
    if not cand:
        continue
    try:
        lib = ctypes.CDLL(cand)
        break
    except OSError:
        pass
if lib is None:
    sys.exit(1)
class QRcode(ctypes.Structure):
    _fields_ = [("version", ctypes.c_int), ("width", ctypes.c_int), ("data", ctypes.POINTER(ctypes.c_ubyte))]
lib.QRcode_encodeString.restype = ctypes.POINTER(QRcode)
lib.QRcode_encodeString.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
lib.QRcode_free.argtypes = [ctypes.POINTER(QRcode)]
qr = lib.QRcode_encodeString(text, 0, 1, 2, 1)  # 版本自动、纠错 M、8 位模式、区分大小写
if not qr:
    sys.exit(1)
w, d = qr.contents.width, qr.contents.data
def dark(x, y):
    return 0 <= x < w and 0 <= y < w and d[y * w + x] & 1
rows = []
for y in range(-2, w + 2, 2):  # 每行字符表示上下两个模块，四周留 2 格空白
    rows.append("".join(" " if dark(x, y) and dark(x, y + 1) else "\u2584" if dark(x, y) else "\u2580" if dark(x, y + 1) else "\u2588"
                        for x in range(-2, w + 2)))
lib.QRcode_free(qr)
sys.stdout.buffer.write(("\n".join(rows) + "\n").encode("utf-8"))
PY
)

ga_label() { echo "${GA_ACCOUNT:-root}@$(hostname)"; }

ga_uri() { # ga_uri 密钥文件：输出 otpauth:// 链接
  python3 - "$1" "$GA_ISSUER" "$(ga_label)" <<'PY'
import sys, urllib.parse
with open(sys.argv[1], encoding="ascii") as fh:
    seed = fh.readline().strip()
issuer, label = sys.argv[2], sys.argv[3]
q = urllib.parse.quote
print(f"otpauth://totp/{q(issuer)}:{q(label)}?secret={seed}&issuer={q(issuer)}&algorithm=SHA1&digits=6&period=30")
PY
}

# ga_show_qr 密钥文件：在终端显示绑定二维码、手动输入用的密钥和 otpauth 链接
ga_show_qr() {
  local uri seed
  uri=$(ga_uri "$1") || { log_err "无法读取动态口令密钥文件 $1"; return 1; }
  seed=$(head -n1 "$1")
  echo "请用手机验证器（Google Authenticator、Microsoft Authenticator、2FAS、Bitwarden 等）扫描下面的二维码："
  echo
  if command -v qrencode >/dev/null 2>&1; then
    printf '%s' "$uri" | qrencode -t ANSIUTF8 -m 2
  elif ! VH_QR_TEXT="$uri" python3 -c "$QR_PY"; then
    log_warn "无法在终端显示二维码（找不到 libqrencode），请用下面的密钥手动添加"
  fi
  echo
  echo "扫不出来时（窗口太小、浅色背景终端），把窗口拉大后重试，或在验证器中选择「输入设置密钥」手动添加："
  echo "    账号：$(ga_label)    类型：基于时间（TOTP，6 位，30 秒）"
  echo "    密钥：$(sed 's/.\{4\}/& /g' <<<"$seed")"
  echo "    链接：$uri"
}

# ---------- 通用 ----------
server_ip() {
  local a
  read -r -a a <<<"${SSH_CONNECTION:-}"
  if [[ -n ${a[2]:-} ]]; then echo "${a[2]}"; else hostname -I 2>/dev/null | awk '{ print $1 }'; fi
}

cur_ports() { sshd_get port | sort -un; }

test_cmd() { echo "ssh -p ${1:-$(cur_ports | head -n1)} $(access_user || echo root)@$(server_ip)"; }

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
  [[ -f $SSHD_DROPIN ]] || printf '# 由 vhm 管理，请勿手动修改；可在 vhm [25] 中回滚\n' >"$SSHD_DROPIN" || return 1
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
  auth_log 2 | grep -F "Accepted publickey for root from ${a[0]} port ${a[1]} " | tail -n1 | grep -Eo 'SHA256:[A-Za-z0-9+/=]+' || true
}

list_keys() {
  load_keys
  if ((${#KEY_FP[@]} == 0)); then
    log_warn "root 没有可用的登录密钥（$ROOT_KEYS）"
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
  confirm_yes "添加密钥 $fp 到 root 的授权列表？" || return "$(_ssh_input_status "$?" 0)"
  change_begin "添加 root 登录密钥 $fp"
  install -d -m 700 "$(dirname "$ROOT_KEYS")"
  change_track "$ROOT_KEYS" || return 1
  if [[ -s $ROOT_KEYS && -n $(tail -c1 "$ROOT_KEYS") ]]; then echo >>"$ROOT_KEYS"; fi
  printf '%s\n' "$line" >>"$ROOT_KEYS"
  chmod 600 "$ROOT_KEYS"
  change_status applied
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
    log_err "这是唯一的登录密钥，删除后将无法登录，已拒绝"
    return 1
  fi
  cur=$(session_fp)
  if [[ -n $cur && ${KEY_FP[$i]} == "$cur" ]]; then
    log_err "这是当前会话正在使用的密钥。请先用其他密钥登录，再删除它"
    return 1
  fi
  confirm_yes "删除密钥 ${KEY_FP[$i]}  ${KEY_DESC[$i]}？" || return "$(_ssh_input_status "$?" 0)"
  change_begin "删除 root 登录密钥 ${KEY_FP[$i]}"
  change_track "$ROOT_KEYS" || return 1
  sed -i "${KEY_LINE[$i]}d" "$ROOT_KEYS"
  change_status applied
  log_ok "已删除（可在 [25] 回滚）"
}

keys_menu() {
  if access_active || access_profile_get root >/dev/null 2>&1; then
    log_info "已按用户配置 SSH，公钥使用 $ACCESS_KEYS_DIR/<用户名>（root 管理，644）。此处不修改旧 root 密钥；如需替换，可先在 [25] 回滚对应登录方式，再通过 [06] 重新配置。"
    return 0
  fi
  while true; do
    title "root 登录密钥（$ROOT_KEYS）"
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
}

# ---------- 状态 ----------
show_status() {
  title "SSH 状态"
  local eff root_eff prl user
  user=$(access_user) || user=root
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
  if [[ $user != root ]]; then
    printf '  %-22s %s\n' "普通管理员" "$user（密钥 + 账户密码 + TOTP）"
    printf '  %-22s %s\n' "动态口令绑定" "$([[ -f $ACCESS_SECRETS_DIR/$user/totp ]] && echo 已绑定 || echo 缺失)"
    printf '  %-22s %s\n' "sudo" "每次新调用验证密码 + TOTP，无认证缓存（配置需保持未被手动修改）"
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
    echo '独立用户登录方式（[06] 修改）：'
    local profile_user profile_mode
    while IFS=$'\t' read -r profile_user profile_mode; do
      [[ -n $profile_user ]] && printf '  %s：%s\n' "$profile_user" "$(auth_mode_label "$profile_mode")"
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
  echo "提示：经常成功登录的固定 IP 可以加入 Fail2Ban 白名单（[16]）。"
}

valid_login_days() { [[ $1 =~ ^[0-9]{1,3}$ ]] && ((10#$1 >= 1 && 10#$1 <= 365)); }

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
  local cur new p others current_ports sync_socket=0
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
  wait_port_allowed "$new" || return "$(_ssh_input_status "$?" 0)"
  echo
  echo "步骤：先同时监听 ${cur[*]} 和 $new → 你用新端口登录确认 → 关闭旧端口。"
  [[ -f $F2B_JAIL ]] && echo "Fail2Ban 的 SSH 防护会自动同步到端口 $new。"
  confirm_yes "确认把 SSH 端口改为 $new？" || return "$(_ssh_input_status "$?" 0)"

  if [[ -f $F2B_JAIL ]]; then hooks+=(fail2ban); fi
  if socket_needs_port_sync; then sync_socket=1; fi
  change_begin "SSH 端口 ${cur[*]} → $new" "${hooks[@]}"
  if ! { change_track "$SSHD_CONFIG" && change_track "$SSHD_DROPIN" &&
    { ((sync_socket == 0)) || change_track "$SSH_SOCKET_DROPIN"; } &&
    { ((${#hooks[@]} == 1)) || change_track "$F2B_JAIL"; }; }; then
    log_err "无法保存修改前的配置，未修改 SSH 配置"
    change_status rolled_back
    return 1
  fi
  guard_start || return 1
  if ! { ensure_include && set_ports "$sync_socket" "${cur[@]}" "$new" && expect_ports "${cur[@]}" "$new"; }; then
    guard_abort
    return 1
  fi
  test_ssh_change "$(test_cmd "$new")" || return "$?"

  # 第二步：关闭旧端口
  if ! { set_ports "$sync_socket" "$new" && expect_ports "$new" && ssh_reload; }; then
    log_err "关闭旧端口失败，正在回滚"
    guard_abort
    return 1
  fi
  if ((${#hooks[@]} > 1)); then
    sed -i -E "s/^[[:space:]]*port[[:space:]]*=.*/port = $new/" "$F2B_JAIL" && f2b_reload ||
      log_warn "Fail2Ban 端口同步失败，请在 [16] 重新保存配置"
  fi
  guard_confirm || return 1
  log_ok "SSH 端口已改为 $new。验证旧端口不再监听后，可删除原防火墙规则"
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
  log_ok "X11 转发已关闭（变更 $CHG_ID，可在 [25] 回滚）"
}

# ---------- 2FA ----------
ga_installed() { [[ -e /lib/x86_64-linux-gnu/security/pam_google_authenticator.so ]] || compgen -G '/lib*/*/security/pam_google_authenticator.so' >/dev/null || compgen -G '/usr/lib*/*/security/pam_google_authenticator.so' >/dev/null || compgen -G '/lib*/security/pam_google_authenticator.so' >/dev/null; }

ga_install() {
  ga_installed && command -v google-authenticator >/dev/null 2>&1 && return 0
  confirm_yes "需要安装 libpam-google-authenticator（动态口令模块），现在安装？" || return "$(_ssh_input_status "$?" 1)"
  apt_install libpam-google-authenticator || return 1
}

totp_check() { # totp_check 密钥文件；从标准输入读取 6 位动态口令
  python3 -c '
import base64, hashlib, hmac, struct, sys, time
with open(sys.argv[1], encoding="ascii") as fh:
    seed = fh.readline().strip()
code = sys.stdin.readline().strip()
key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
t = int(time.time()) // 30
for d in (-1, 0, 1):
    h = hmac.new(key, struct.pack(">Q", t + d), hashlib.sha1).digest()
    o = h[-1] & 15
    if "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000) == code:
        sys.exit(0)
sys.exit(1)
' "$1"
}

# 生成新绑定到临时文件并校验一次动态口令；成功后输出临时文件路径
ga_bind_new() {
  local f="$GA_FILE.vhm-new" code i=0 rc
  rm -f -- "$f"
  time_synced || log_warn "系统时间未同步，动态口令可能校验失败（timedatectl set-ntp true）"
  local out
  # -C：不在这里要求输入验证码（vhm 随后自己校验）。新版 google-authenticator 默认会提示
  # 「Enter code from app」，而输出被捕获后提示不可见，程序会一直等待输入，看起来像卡住。
  # </dev/null 保证即使将来又多出交互提问，也会立即失败而不是挂起。
  if ! out=$(google-authenticator -t -d -f -C -r 3 -R 30 -w 3 -e 5 -Q NONE -s "$f" \
    -i "$GA_ISSUER" -l "$(ga_label)" </dev/null 2>&1) || [[ ! -s $f ]]; then
    # 工具失败输出可能包含刚生成的种子/应急码：只回显到当前终端，不写入日志
    printf '%s\n' "$(tail -n 3 <<<"$out" | redact)" >&2
    log_err "生成动态口令密钥失败（工具输出如上，仅显示在终端）"
    rm -f -- "$f"
    return 1
  fi
  unset out
  ga_show_qr "$f" >&2 || { rm -f -- "$f"; return 1; }
  echo >&2
  while [[ ${VH_MENU_MODE:-0} == 1 ]] || ((i < 3)); do
    i=$((i + 1))
    read_user_input "输入验证器上显示的 6 位动态口令: " code || {
      rc=$?
      rm -f -- "$f"
      return "$(_ssh_input_status "$rc" 1)"
    }
    if [[ $code =~ ^[0-9]{6}$ ]] && totp_check "$f" <<<"$code"; then
      log_ok "动态口令正确" >&2
      echo >&2
      printf '%s请把下面 5 个应急码抄下来保存在安全的地方（每个只能用一次，手机丢失时使用）：%s\n' "$C_Y" "$C_0" >&2
      grep -E '^[0-9]{8}$' "$f" | sed 's/^/    /' >&2
      if [[ ${VH_MENU_MODE:-0} == 1 ]]; then
        confirm_yes '已把应急码保存在安全的地方，继续绑定？' >&2 || {
          rc=$?
          rm -f -- "$f"
          return "$rc"
        }
      else
        read -r -p "已保存应急码？按 Enter 继续 " _ || true
      fi
      chmod 400 "$f"
      echo "$f"
      return 0
    fi
    if [[ ${VH_MENU_MODE:-0} == 1 ]]; then
      log_warn '动态口令不正确，请重新输入；输入 0 返回管理台。' >&2
    else
      log_warn "动态口令不正确（还剩 $((3 - i)) 次）" >&2
    fi
  done
  rm -f -- "$f"
  log_err "未通过校验，绑定已取消"
  return 1
}

pam_set_auth_mode() {
  python3 - "$PAM_SSHD" "$PAM_GA_LINE" "$PAM_MARK" "$1" <<'PY'
import os, re, sys, tempfile
path, ga, mark, mode = sys.argv[1:]
lines = open(path, encoding="utf-8").read().splitlines()
out, common_seen = [], False
totp = mode.endswith("_totp")
password_totp = mode == "password_totp"
for line in lines:
    s = line.strip()
    if re.match(r"auth\s+\S+\s+pam_google_authenticator\.so", s):
        continue
    if line.startswith(mark) and re.match(r"(@include\s+common-auth|auth\s+substack\s+common-auth)\b", line[len(mark):]):
        line = line[len(mark):]
        s = line.strip()
    if re.match(r"@include\s+common-auth\b|auth\s+substack\s+common-auth\b", s):
        common_seen = True
        if mode == "key_totp":
            out += [mark + line, ga]
        elif password_totp:
            out += [line, ga]
        else:
            out.append(line)
        continue
    out.append(line)
if totp and not common_seen:
    if password_totp:
        sys.exit("[错误] PAM 中找不到 common-auth，不能安全配置「密码 + 动态口令」模式")
    out.append(ga)
data = "\n".join(out) + "\n"
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".sshd.vhm-")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

auth_mode_label() {
  case $1 in
    password) echo "密码登录（不建议）" ;;
    key) echo "密钥登录" ;;
    password_totp) echo "密码 + 动态口令" ;;
    key_totp) echo "密钥 + 动态口令（推荐）" ;;
    key_password_totp) echo "密钥 + 账户密码 + 动态口令" ;;
    totp_only) echo "仅动态口令（未包含系统密码，建议改为密码 + 动态口令）" ;;
    mixed) echo "密码或密钥（未限制）" ;;
    *) echo "自定义配置" ;;
  esac
}

change_root_password() {
  title "修改 root 系统密码"
  echo "通过系统 passwd 修改，输入内容不会回显。vhm 不读取或保存新旧密码。"
  confirm_yes "继续修改 root 密码？" || return "$(_ssh_input_status "$?" 0)"
  passwd root || { log_err "passwd 未能修改 root 密码"; return 1; }
  log_ok "root 系统密码已更新"
}

configure_auth_mode() {
  if access_active || [[ -f $(access_profile_state) ]]; then
    log_err "已按用户配置 SSH。请通过 [06] 选择用户再更改登录方式；管理员方案需先在 [25] 回滚迁移。"
    return 1
  fi
  local mode=$1 current newga="" need_keys=0 need_password=0 need_totp=0 need_include=0
  local method password pubkey kbd permit
  case $mode in
    password) method=password; password=yes; pubkey=no; kbd=no; permit=yes; need_password=1 ;;
    key) method=publickey; password=no; pubkey=yes; kbd=no; permit=prohibit-password; need_keys=1 ;;
    password_totp) method=keyboard-interactive; password=no; pubkey=no; kbd=yes; permit=yes; need_password=1; need_totp=1 ;;
    key_totp) method=publickey,keyboard-interactive; password=no; pubkey=yes; kbd=yes; permit=yes; need_keys=1; need_totp=1 ;;
    *) log_err "未知 SSH 登录方式：$mode"; return 1 ;;
  esac
  current=$(ssh_auth_mode)
  if [[ $current == "$mode" ]]; then log_ok "当前已是 $(auth_mode_label "$mode")"; return 0; fi
  if ((need_keys)); then
    load_keys
    [[ -n ${KEY_FP[*]} ]] || { log_err "root 没有授权 SSH 密钥，请先用 [04] 添加"; return 1; }
  fi
  if ((need_password)); then
    local password_status
    password_status=$(passwd -S root 2>/dev/null | awk '{print $2}')
    [[ $password_status == P ]] || { log_err "root 当前没有可用系统密码（passwd 状态：${password_status:-未知}），请先修改密码"; return 1; }
  fi
  if ((need_totp)); then
    time_synced || log_warn "系统时间未同步，TOTP 可能校验失败"
    ga_install || return "$?"
    [[ -f $GA_FILE ]] || newga=$(ga_bind_new) || return "$?"
  fi
  case $mode in
    password) log_warn "密码单独登录不建议用于公网 VPS" ;;
    password_totp) log_info "登录时由 PAM 依次验证 root 系统密码和 6 位动态口令" ;;
    key_totp)
      [[ -d /opt/1panel ]] && log_warn "1Panel 网页终端通过 SSH 连接本机，启用后将无法使用"
      echo "请保持当前窗口，另开窗口测试密钥 + 动态口令登录。"
      ;;
  esac
  confirm_yes "将 SSH 登录方式改为：$(auth_mode_label "$mode")？" || {
    local rc=$?
    [[ -z $newga ]] || rm -f -- "$newga"
    return "$(_ssh_input_status "$rc" 0)"
  }
  change_begin "SSH 登录方式：$(auth_mode_label "$mode")" sshd
  has_dropin_include || need_include=1
  if ! { { ((need_include == 0)) || change_track "$SSHD_CONFIG"; } && change_track "$PAM_SSHD" && change_track "$SSHD_DROPIN" &&
    { [[ -z $newga ]] || change_track "$GA_FILE"; }; }; then
    [[ -z $newga ]] || rm -f -- "$newga"
    log_err "无法保存修改前的配置，未修改 SSH 配置"
    change_status rolled_back
    return 1
  fi
  guard_start || { [[ -z $newga ]] || rm -f -- "$newga"; return 1; }
  {
    { ((need_include == 0)) || ensure_include; } &&
      { [[ -z $newga ]] || mv -f -- "$newga" "$GA_FILE"; } &&
      pam_set_auth_mode "$mode" &&
      dropin_set UsePAM yes &&
      dropin_set PasswordAuthentication "$password" &&
      dropin_set PubkeyAuthentication "$pubkey" &&
      dropin_set PermitEmptyPasswords no &&
      dropin_set KbdInteractiveAuthentication "$kbd" &&
      dropin_set ChallengeResponseAuthentication "$kbd" &&
      dropin_set AuthenticationMethods "$method" &&
      dropin_set PermitRootLogin "$permit"
  } || { [[ -z $newga ]] || rm -f -- "$newga"; log_err "写入配置失败，正在回滚"; guard_abort; return 1; }
  if ! { expect_eff authenticationmethods "$method" &&
    expect_eff passwordauthentication "$password" &&
    expect_eff pubkeyauthentication "$pubkey" &&
    expect_eff kbdinteractiveauthentication "$kbd" &&
    expect_eff permitemptypasswords no &&
    expect_eff permitrootlogin "$permit" &&
    expect_eff usepam yes; }; then
    guard_abort
    return 1
  fi
  test_ssh_change "$(test_cmd)" || return "$?"
  guard_confirm || return 1
  log_ok "SSH 登录方式已改为：$(auth_mode_label "$mode")"
}

auth_mode_menu() {
  bash "$VH_DIR/vh-access.sh" auth-menu
}

tfa_rebind() {
  ga_install || return "$?"
  local newga guarded=0
  newga=$(ga_bind_new) || return "$?"
  change_begin "重新绑定 root 动态口令"
  if ! change_track "$GA_FILE"; then
    rm -f -- "$newga"
    log_err "无法备份动态口令，绑定未更改"
    change_status rolled_back
    return 1
  fi
  if tfa_enabled; then
    guard_start || { rm -f -- "$newga"; return 1; }
    guarded=1
  fi
  if ! mv -f -- "$newga" "$GA_FILE"; then
    rm -f -- "$newga"
    log_err "无法保存新的动态口令，正在回滚"
    guard_abort
    return 1
  fi
  if ((guarded)); then
    log_info "旧的动态口令和应急码已失效"
    guard_wait_confirm "$(test_cmd)" || return "$?"
    guard_confirm || return 1
  else
    change_status applied || { log_err "已更新动态口令，但无法记录变更状态"; return 1; }
  fi
  log_ok "已重新绑定"
}

tfa_codes() {
  [[ -f $GA_FILE ]] || { log_warn "root 尚未绑定动态口令"; return 0; }
  local codes
  codes=$(grep -E '^[0-9]{8}$' "$GA_FILE" || true)
  if [[ -z $codes ]]; then
    log_warn "应急码已全部用完，请选择「重新绑定」生成新的"
    return 0
  fi
  echo "剩余应急码（每个只能用一次）："
  sed 's/^/    /' <<<"$codes"
}

tfa_qr() {
  [[ -f $GA_FILE ]] || { log_warn "root 尚未绑定动态口令，请先用 [06] 启用 2FA"; return 0; }
  log_warn "二维码和密钥就等于你的动态口令。请确认周围没人看屏幕，终端也没有在录屏或记录会话日志"
  confirm_yes "显示 root 的动态口令二维码？" || return "$(_ssh_input_status "$?" 0)"
  echo
  ga_show_qr "$GA_FILE"
  echo
  echo "可以用它在新手机或第二个验证器上添加同一个账号，原来手机上的口令仍然有效。"
  echo "如果担心密钥已经泄露，请改用「重新绑定」，旧的二维码和应急码会全部失效。"
}

tfa_disable() {
  tfa_enabled || tfa_pam_on || tfa_pam_nullok || { log_info "2FA 未启用"; return 0; }
  echo "关闭 2FA 后将改为仅 SSH 密钥登录。动态口令绑定文件会保留，以后可再次启用。"
  confirm_yes "关闭 2FA 并切换到密钥登录？" || return "$(_ssh_input_status "$?" 0)"
  configure_auth_mode key
}

tfa_manage() {
  if access_active || [[ -f $(access_profile_state) ]]; then
    bash "$VH_DIR/vh-access.sh" 2fa-menu
    return
  fi
  tfa_legacy_manage
}

tfa_legacy_manage() {
  menu_loop tfa_legacy_menu_step
}

tfa_legacy_menu_step() {
  title "2FA 管理"
  if tfa_enabled; then
    log_ok "2FA 已启用：$(auth_mode_label "$(ssh_auth_mode)")"
  elif tfa_pam_nullok; then
    log_warn "PAM 带 nullok：未绑定动态口令也能登录，不算真正启用；请在 [06] 重新选择登录方式"
  else
    log_info "2FA 未启用（[06] 可选择登录方式）"
  fi
  echo
  echo "  [1] 显示绑定二维码（在新手机 / 第二个验证器上添加同一账号）"
  echo "  [2] 重新绑定（换新密钥：密钥泄露 / 应急码用完）"
  echo "  [3] 查看剩余应急码"
  echo "  [4] 关闭 2FA"
  echo "  [0] 返回"
  local c
  c=$(read_choice "请选择：" '0 1 2 3 4') || return "$(_ssh_input_status "$?" 0)"
  case $c in
    1) tfa_qr ;;
    2) tfa_rebind ;;
    3) tfa_codes ;;
    4) tfa_disable ;;
  esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case ${1:-status} in
    status) show_status ;;
    keys) need_root; with_lock keys_menu ;;
    port) need_root; with_lock change_port ;;
    x11-off) need_root; with_lock disable_x11_forwarding ;;
    2fa-enable | auth-mode) need_root; with_lock auth_mode_menu ;;
    2fa-manage) need_root; with_lock tfa_manage ;;
    logins) show_logins ;;
    *) die "未知参数：$1" ;;
  esac
fi
