# shellcheck shell=bash
# shellcheck disable=SC2034
# SSH 生效配置读取、服务重载与 2FA 状态；由 vh-common.sh 加载，不要单独执行

# ---------- SSH ----------
SSH_READ_SNAPSHOT=0
declare -A SSH_READ_DATA=()

ssh_status_snapshot() {
  SSH_READ_SNAPSHOT=0
  SSH_READ_DATA=()
  SSH_READ_DATA[effective]=$(sshd_eff) || true
  SSH_READ_DATA[view]=${SSH_READ_DATA[effective]}
  if [[ -z ${SSH_READ_DATA[view]} ]]; then
    SSH_READ_DATA[view]=$(sshd_conf_view 2>/dev/null) || true
  fi
  SSH_READ_DATA[root]=$(sshd_eff_for root) || true
  SSH_READ_DATA[login]=$(ssh_login_user) || true
  if [[ -n ${SSH_READ_DATA[login]} && ${SSH_READ_DATA[login]} != root ]]; then
    SSH_READ_DATA[login-effective]=$(sshd_eff_for "${SSH_READ_DATA[login]}") || true
  fi
  SSH_READ_DATA[pam-path]=$(ssh_pam_auth_file)
  SSH_READ_DATA[pam-content]=$(cat "${SSH_READ_DATA[pam-path]}" 2>/dev/null) || true
  SSH_READ_SNAPSHOT=1
}

access_user() {
  local user
  user=$(conf_get ACCESS_USER "$ACCESS_STATE") || return 1
  [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ && $user != root ]] || return 1
  printf '%s\n' "$user"
}
access_active() { [[ -n $(access_user) ]]; }

# 显示原始 SSH 登录账户；sudo/su 后仍沿用实际连接进程的身份，不读取登录环境变量。
ssh_login_user() {
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    [[ -n ${SSH_READ_DATA[login]} ]] || return 1
    printf '%s\n' "${SSH_READ_DATA[login]}"
  else
    _ssh_login_identity '' ''
  fi
}

_ssh_login_identity() { # [预期用户名 UID [sudo-i]]；验收返回每条连接独有的监控进程 PID:启动时钟
  python3 - "$1" "$2" "${3:-}" 2>/dev/null <<'PY'
import os
import pwd
import re
import stat
import sys

title = re.compile(rb'(sshd(?:-session)?): ([A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\$?)(?:@(?:notty|pts/[0-9]+(?:,pts/[0-9]+)*))?')
expected = sys.argv[1:3]
login_shell = sys.argv[3:] == ['sudo-i']


def process(path):
    with open(path + '/status', encoding='ascii', errors='replace') as stream:
        status = dict(line.split(':', 1) for line in stream if ':' in line)
    return int(status['PPid']), tuple(map(int, status['Uid'].split()[:2]))


def arguments(path):
    with open(path + '/cmdline', 'rb') as stream:
        raw = stream.read(4097)
    if not raw.endswith(b'\0') or len(raw) > 4096:
        raise ValueError('invalid process title')
    return raw.rstrip(b'\0').split(b'\0')


def trusted(path):
    info = os.stat(path + '/exe')
    return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def sudo_login(chain, uid):
    # sudo 的 use_pty 可在调用者与登录 shell 之间多保留一个监控进程。
    for index, (path, ids) in enumerate(chain):
        if not os.path.samefile(path + '/exe', '/usr/bin/sudo'):
            continue
        if index == 0:
            return False
        shell, shell_ids = chain[index - 1]
        if (shell_ids != (0, 0) or not os.path.samefile(shell + '/exe', pwd.getpwnam('root').pw_shell)
                or not arguments(shell)[0].startswith(b'-')):
            return False
        for current, identity in chain[index:index + 2]:
            if not os.path.samefile(current + '/exe', '/usr/bin/sudo'):
                break
            if not trusted(current) or identity not in ((0, 0), (uid, 0)):
                return False
            index += 1
        caller = chain[index][1]
        options = arguments(chain[index - 1][0])[1:]
        return caller == (uid, uid) and options in ([b'-i'], [b'-k', b'-i'], [b'-i', b'-k'], [b'-ki'], [b'-ik'])
    return False


pid = os.getppid()
seen = set()
chain = []
try:
    while pid > 1 and pid not in seen and len(seen) < 128:
        seen.add(pid)
        path = f'/proc/{pid}'
        pid, ids = process(path)
        chain.append((path, ids))
        executable = re.sub(r' \(deleted\)$', '', os.path.basename(os.readlink(path + '/exe')))
        if executable not in ('sshd', 'sshd-session'):
            continue
        match = title.fullmatch(arguments(path)[0].rstrip(b' '))
        if not match or not trusted(path):
            sys.exit(1)
        program, username = (value.decode('ascii') for value in match.groups())
        account = pwd.getpwnam(username)
        uid = account.pw_uid
        if program != executable or account.pw_name != username or ids != (uid, uid):
            sys.exit(1)
        if uid != 0:
            monitor = f'/proc/{pid}'
            names = (f'{program}: {username} [priv]', f'{program}: {username} [postauth]')
            if (process(monitor)[1] != (0, 0) or not os.path.samefile(path + '/exe', monitor + '/exe')
                    or arguments(monitor)[0].rstrip(b' ').decode('ascii') not in names):
                sys.exit(1)
        if not expected[0]:
            print(username)
            sys.exit(0)
        if not uid or expected != [username, str(uid)]:
            sys.exit(1)
        if login_shell and not sudo_login(chain, uid):
            sys.exit(2)
        # 监控进程早于认证和终端创建；阶段开始前已建立的连接不能凭新开终端通过。
        with open(monitor + '/stat', encoding='ascii', errors='replace') as stream:
            started = stream.read().rsplit(')', 1)[1].split()[19]
        print(f'{pid}:{int(started)}')
        sys.exit(0)
except (OSError, IndexError, KeyError, ValueError):
    pass
sys.exit(1)
PY
}

# 变更验收必须按指定用户和真实连接上下文核对；失败不能退回无 Match 上下文的 -T。
sshd_eff_for() { # sshd_eff_for 用户 [来源地址]
  local user=$1 addr=${2:-} local_addr local_port out
  if [[ $SSH_READ_SNAPSHOT == 1 && -z $addr ]]; then
    if [[ $user == root ]]; then
      [[ -n ${SSH_READ_DATA[root]} ]] || return 1
      printf '%s\n' "${SSH_READ_DATA[root]}"
      return 0
    elif [[ -n $user && $user == "${SSH_READ_DATA[login]}" ]]; then
      [[ -n ${SSH_READ_DATA[login-effective]} ]] || return 1
      printf '%s\n' "${SSH_READ_DATA[login-effective]}"
      return 0
    fi
  fi
  local connection=()
  read -r -a connection <<<"${SSH_CONNECTION:-}"
  [[ -n $addr ]] || addr=${connection[0]:-203.0.113.1}
  [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || return 1
  [[ $addr =~ ^[0-9a-fA-F:.]+$ ]] || addr=203.0.113.1
  local_addr=${connection[2]:-127.0.0.1}
  local_port=${connection[3]:-22}
  mkdir -p /run/sshd 2>/dev/null
  out=$(vh_bounded 10 "$SSHD_BIN" -T -C "user=$user,host=vhm-check,addr=$addr,laddr=$local_addr,lport=$local_port" 2>/dev/null) || return 1
  [[ -n $out ]] || return 1
  awk '{ $1 = tolower($1); print }' <<<"$out"
}

ssh_x11_value() { # 按指定用户和当前连接读取生效值，不使用解析文件的推测结果
  local out
  out=$(sshd_eff_for "$1") || return 1
  awk '$1 == "x11forwarding" { print $2 }' <<<"$out"
}

if [[ -z ${SSHD_BIN:-} ]]; then
  if [[ -x /usr/sbin/sshd ]]; then SSHD_BIN=/usr/sbin/sshd; else SSHD_BIN=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd); fi
fi
sshd_test() { mkdir -p /run/sshd 2>/dev/null; vh_bounded 10 "$SSHD_BIN" -t 2>&1; }
# 生效配置：优先按当前 SSH 客户端的真实来源地址计算（让 Match 块生效）；
# 从控制台 / VNC 运行时没有来源地址，用一个文档保留地址代替。不支持 -C 时退回 sshd -T。
sshd_eff() {
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    [[ -n ${SSH_READ_DATA[effective]} ]] || return 1
    printf '%s\n' "${SSH_READ_DATA[effective]}"
    return 0
  fi
  local out addr user status
  mkdir -p /run/sshd 2>/dev/null
  addr=${SSH_CONNECTION:-}
  addr=${addr%% *}
  if [[ -z $addr ]]; then
    addr=$(who am i 2>/dev/null | awk '{ print $NF }' | tr -d '()')
  fi
  [[ $addr =~ ^[0-9a-fA-F:.]+$ ]] || addr=203.0.113.1
  user=$(access_user) || user=$(access_single_user) || user=root
  out=$(vh_bounded 10 "$SSHD_BIN" -T -C "user=$user,host=vhm-check,addr=$addr" 2>/dev/null) || {
    status=$?
    [[ $status != 124 && $status != 137 ]] || return 1
    out=""
  }
  [[ -n $out ]] || out=$(vh_bounded 10 "$SSHD_BIN" -T 2>/dev/null) || out=""
  # OpenSSH 10.x 的 sshd -T 输出配置名用驼峰（Port、PasswordAuthentication），旧版是全小写；统一转成小写
  [[ -n $out ]] && awk '{ $1 = tolower($1); print }' <<<"$out"
}
sshd_eff_err() { mkdir -p /run/sshd 2>/dev/null; vh_bounded 10 "$SSHD_BIN" -T 2>&1 >/dev/null | tail -n 3; }

# sshd -T 失败时，直接解析配置文件得到同样格式的「键 值」行（含 Include，遇到 Match 停止，未设置的用 OpenSSH 默认值）。
# 只用于显示和判断状态；修改 SSH 时的生效值校验仍然只认 sshd -T。
sshd_conf_view() {
  python3 - "$SSHD_CONFIG" <<'PY'
import glob, os, re, sys
defaults = {"passwordauthentication": "yes", "pubkeyauthentication": "yes", "permitrootlogin": "prohibit-password",
            "kbdinteractiveauthentication": "yes", "usepam": "no", "authenticationmethods": "any"}
alias = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
vals, ports = {}, []
def walk(path, depth=0):
    if depth > 8:
        return
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return
    for line in lines:
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        parts = re.split(r"[\s=]+", s, maxsplit=1)
        k = alias.get(parts[0].lower(), parts[0].lower())
        v = parts[1].strip() if len(parts) > 1 else ""
        if k == "match":
            return
        if k == "include":
            for pat in v.split():
                if not os.path.isabs(pat):
                    pat = os.path.join("/etc/ssh", pat)
                for f in sorted(glob.glob(pat)):
                    walk(f, depth + 1)
        elif k == "port":
            ports.append(v)
        elif k in defaults:
            vals.setdefault(k, v.lower())  # sshd 对同一配置项取第一个值
walk(sys.argv[1])
for p in ports or ["22"]:
    print("port", p)
for k, d in defaults.items():
    print(k, vals.get(k, d))
PY
}

# 显示用的生效配置：sshd -T 优先，失败时退回解析配置文件
sshd_view() {
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    [[ -n ${SSH_READ_DATA[view]} ]] || return 1
    printf '%s\n' "${SSH_READ_DATA[view]}"
    return 0
  fi
  local out
  out=$(sshd_eff) || out=""
  [[ -n $out ]] || out=$(sshd_conf_view 2>/dev/null) || out=""
  [[ -n $out ]] && printf '%s\n' "$out"
}
sshd_view_src() { if [[ -n $(sshd_eff) ]]; then echo "sshd -T"; else echo "配置文件（sshd -T 失败）"; fi; }
sshd_get() {
  local out
  out=$(sshd_view) || out=""
  awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print }' <<<"$out"
}
ssh_service() { if vh_systemctl cat ssh.service >/dev/null 2>&1; then echo ssh; else echo sshd; fi; }
ssh_socket_used() { vh_systemctl is-enabled --quiet ssh.socket 2>/dev/null || vh_systemctl is-active --quiet ssh.socket 2>/dev/null; }

ssh_reload() {
  local out svc
  out=$(sshd_test) || { log_err "sshd 配置检查未通过：$out"; return 1; }
  svc=$(ssh_service)
  if ssh_socket_used; then
    vh_systemctl daemon-reload || return 1
    vh_systemctl restart ssh.socket || return 1
    vh_systemctl try-restart "$svc" || return 1
  elif vh_systemctl is-active --quiet "$svc"; then
    vh_systemctl reload "$svc" || vh_systemctl restart "$svc" || return 1
  else
    vh_systemctl start "$svc" || return 1
  fi
}

ssh_pam_auth_file() {
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    printf '%s\n' "${SSH_READ_DATA[pam-path]}"
    return 0
  fi
  local user
  user=$(access_user) || user=$(access_single_user) || user=root
  if access_profile_get "$user" >/dev/null 2>&1; then
    access_profile_pam "$user"
  elif [[ -f $(access_profile_state) && -f $PAM_ACCESS_LEGACY ]]; then
    printf '%s\n' "$PAM_ACCESS_LEGACY"
  else
    printf '%s\n' "$PAM_SSHD"
  fi
}
tfa_pam_lines() {
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    grep -E '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' <<<"${SSH_READ_DATA[pam-content]}"
    return
  fi
  local pam
  pam=$(ssh_pam_auth_file)
  grep -E '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "$pam" 2>/dev/null
}
# 带 nullok 时未绑定动态口令也可以跳过，不能算真正启用
tfa_pam_on() {
  local lines
  lines=$(tfa_pam_lines) || return 1
  grep -qv 'nullok' <<<"$lines"
}
tfa_pam_nullok() {
  local lines
  lines=$(tfa_pam_lines) || return 1
  grep -q 'nullok' <<<"$lines"
}
tfa_enabled() {
  local mode
  mode=$(sshd_get authenticationmethods)
  tfa_pam_on && [[ $mode == *keyboard-interactive* ]]
}

ssh_auth_mode() {
  local methods password pubkey tfa common_auth pam
  methods=$(sshd_get authenticationmethods)
  password=$(sshd_get passwordauthentication)
  pubkey=$(sshd_get pubkeyauthentication)
  tfa=$(tfa_pam_on && echo yes || echo no)
  pam=$(ssh_pam_auth_file)
  common_auth=no
  if [[ $SSH_READ_SNAPSHOT == 1 ]]; then
    if grep -Eq '^[[:space:]]*(@include[[:space:]]+common-auth|auth[[:space:]]+substack[[:space:]]+common-auth)' <<<"${SSH_READ_DATA[pam-content]}"; then common_auth=yes; fi
  elif grep -Eq '^[[:space:]]*(@include[[:space:]]+common-auth|auth[[:space:]]+substack[[:space:]]+common-auth)' "$pam" 2>/dev/null; then common_auth=yes; fi
  if [[ $tfa == yes && $methods == *publickey,keyboard-interactive* ]]; then
    if [[ $common_auth == yes ]]; then echo key_password_totp; else echo key_totp; fi
  elif [[ $tfa == yes && ( $methods == keyboard-interactive || $methods == keyboard-interactive:pam ) ]]; then
    if [[ $common_auth == yes ]]; then echo password_totp; else echo totp_only; fi
  elif [[ $methods == publickey && $pubkey == yes ]]; then echo key
  elif [[ $methods == password && $password == yes ]]; then echo password
  elif [[ $methods == any && $password == yes && $pubkey == yes ]]; then echo mixed
  else echo custom
  fi
}
