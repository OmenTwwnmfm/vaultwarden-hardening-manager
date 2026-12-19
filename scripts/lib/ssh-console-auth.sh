# shellcheck shell=bash
PAM_GA_LINE='auth required pam_google_authenticator.so'
PAM_MARK='#vhm# '
GA_ISSUER=VPS-SSH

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
    key_password) echo "密钥 + 账户密码" ;;
    password_totp) echo "密码 + 动态口令" ;;
    key_totp) echo "密钥 + 动态口令（推荐）" ;;
    key_password_totp) echo "密钥 + 账户密码 + 动态口令" ;;
    totp_only) echo "仅动态口令（未包含系统密码，建议改为密码 + 动态口令）" ;;
    mixed) echo "密码或密钥（未限制）" ;;
    *) echo "自定义配置" ;;
  esac
}

change_root_password() {
  bash "$VH_DIR/vh-access.sh" passwords
}

configure_auth_mode() {
  if access_active || [[ -f $(access_profile_state) ]]; then
    log_err "已按用户配置 SSH。请通过 [08] 选择用户再更改登录方式；管理员方案需先在 [26] 回滚迁移。"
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
    [[ -n ${KEY_FP[*]} ]] || { log_err "root 没有授权 SSH 密钥，请先用 [05] 添加"; return 1; }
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
  VH_ASSUME_YES=0 confirm_yes '重新绑定 root SSH TOTP？旧验证码和应急码失效；回滚需保留旧验证器' || return "$(_ssh_input_status "$?" 0)"
  ga_install || return "$?"
  local newga guarded=0 deadline
  newga=$(ga_bind_new) || return "$?"
  change_begin "重新绑定 root 动态口令" || { rm -f -- "$newga"; return 1; }
  if ! change_track "$GA_FILE"; then
    rm -f -- "$newga"
    log_err "无法备份动态口令，绑定未更改"
    change_status rolled_back
    return 1
  fi
  if tfa_enabled; then
    deadline=$((SECONDS + GUARD_SECONDS))
    guard_start || { rm -f -- "$newga"; return 1; }
    guarded=1
  fi
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] || exit 1
    ((guarded == 0 || SECONDS < deadline)) || exit 1
    mv -f -- "$newga" "$GA_FILE"
  ); then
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
  VH_ASSUME_YES=0 confirm_yes '应急码属于敏感凭据，确认显示？' || return "$(_ssh_input_status "$?" 0)"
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
  [[ -f $GA_FILE ]] || { log_warn "root 尚未绑定动态口令，请先用 [08] 配置 SSH TOTP"; return 0; }
  log_warn "二维码和密钥就等于你的动态口令。请确认周围没人看屏幕，终端也没有在录屏或记录会话日志"
  VH_ASSUME_YES=0 confirm_yes "显示 root 的动态口令二维码？" || return "$(_ssh_input_status "$?" 0)"
  echo
  ga_show_qr "$GA_FILE"
  echo
  echo "可以用它在新手机或第二个验证器上添加同一个账号，原来手机上的口令仍然有效。"
  echo "如果担心密钥已经泄露，请改用「重新绑定」，旧的二维码和应急码会全部失效。"
}

tfa_disable() {
  tfa_enabled || tfa_pam_on || tfa_pam_nullok || { log_info "2FA 未启用"; return 0; }
  echo "关闭 2FA 后将改为仅 SSH 密钥登录。动态口令绑定文件会保留，以后可再次启用。"
  VH_ASSUME_YES=0 confirm_yes "关闭 2FA 并切换到密钥登录？" || return "$(_ssh_input_status "$?" 0)"
  configure_auth_mode key
}

tfa_manage() {
  bash "$VH_DIR/vh-access.sh" 2fa-menu
}

tfa_legacy_manage() {
  menu_loop tfa_legacy_menu_step
}

tfa_legacy_menu_step() {
  title "2FA 管理"
  if tfa_enabled; then
    log_ok "2FA 已启用：$(auth_mode_label "$(ssh_auth_mode)")"
  elif tfa_pam_nullok; then
    log_warn "PAM 带 nullok：未绑定动态口令也能登录，不算真正启用；请在 [08] 重新选择登录方式"
  else
    log_info "2FA 未启用（[08] 可选择登录方式）"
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
