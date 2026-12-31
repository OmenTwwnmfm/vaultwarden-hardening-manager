# shellcheck shell=bash

PAM_SU=${PAM_SU:-/etc/pam.d/su}
PAM_SU_L=${PAM_SU_L:-/etc/pam.d/su-l}

_access_su_owner_uid() { printf '0\n'; }

access_su_pam_check() {
  python3 - "$PAM_SU" "$PAM_SU_L" "$PAM_COMMON_AUTH" "$(_access_su_owner_uid)" <<'PY'
import os
from pathlib import Path
import re
import stat
import sys

su, login, common = map(Path, sys.argv[1:4])
owner = int(sys.argv[4])

def checked(path):
    if not path.is_absolute() or any(part in ('.', '..') for part in str(path).split('/')):
        raise ValueError('PAM 路径必须是规范绝对路径')
    for current in (*reversed(path.parents), path):
        info = current.lstat()
        sticky = stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if (stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, owner) or
                (info.st_mode & 0o022 and not sticky)):
            raise ValueError('PAM 路径属主或权限不安全：' + str(current))
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner:
        raise ValueError('PAM 配置必须是可信普通文件：' + str(path))
    return path.read_text(encoding='utf-8')

def lines(path):
    entries = []
    for raw in checked(path).splitlines():
        line = ' '.join(raw.split('#', 1)[0].split())
        if line:
            if '\\' in line:
                raise ValueError('不支持带续行的 su PAM 策略')
            entries.append(line)
    return entries

def auth_rules(path):
    rules = []
    for line in lines(path):
        parts = line.split()
        if parts[0] == '@include':
            if len(parts) != 2 or parts[1] not in ('common-auth', 'common-account', 'common-session', 'common-password', 'common-session-noninteractive'):
                raise ValueError('su PAM 含无法确认的 include')
            if parts[1] == 'common-auth':
                rules.append('auth include common-auth')
            else:
                category = parts[1].split('-')[1]
                if any(not re.match(r'^-?' + category + r'\s', entry) for entry in lines(path.parent / parts[1])):
                    raise ValueError('su PAM 的非认证 include 含额外规则')
        elif parts[0] in ('auth', '-auth'):
            rules.append(line)
        elif parts[0].lstrip('-') not in ('account', 'password', 'session'):
            raise ValueError('无法识别的 su PAM 规则')
    return rules

try:
    if su.parent != login.parent or su.parent != common.parent or (su.name, login.name, common.name) != ('su', 'su-l', 'common-auth'):
        raise ValueError('su、su-l 和 common-auth 必须使用同目录的标准服务名')
    standard = ['auth sufficient pam_rootok.so', 'auth include common-auth']
    for service in (su, login):
        rules = auth_rules(service)
        normalized = [rule.replace('auth substack ', 'auth include ', 1) for rule in rules]
        if normalized != standard and not (service == login and normalized == ['auth include su']):
            raise ValueError('su 不是受支持的系统密码认证栈；请先人工审核，未修改 PAM')
    password = lines(common)
    unix = r'auth \[success=1 default=ignore\] pam_unix\.so(?: (?:nullok|try_first_pass))*'
    if (len(password) not in (3, 4) or not re.fullmatch(unix, password[0]) or
            password[1:3] != ['auth requisite pam_deny.so', 'auth required pam_permit.so'] or
            (len(password) == 4 and password[3] != 'auth optional pam_cap.so')):
        raise ValueError('common-auth 不是受支持的本地密码认证栈')
except (OSError, ValueError, UnicodeError) as error:
    print('su 安全预检拒绝：' + str(error), file=sys.stderr)
    sys.exit(1)
PY
}

access_su_unprivileged() {
  local user=$1 groups status=0
  groups=$(id -nG "$user") || return 1
  if [[ " $groups " =~ [[:space:]](sudo|wheel|admin|docker|lxd|incus|disk)[[:space:]] ]]; then
    log_err "$user 属于管理或可提权用户组，请先人工核对并移除授权；此方案不会自动撤销权限。"
    return 1
  fi
  if command -v sudo >/dev/null 2>&1; then
    access_sudo_list_rules "$user" || status=$?
    case $status in
      1) ;;
      0) log_err "$user 已有 sudo 授权；请使用没有 sudo 权限的 SSH 普通用户。"; return 1 ;;
      *) log_err "无法确认 $user 没有 sudo 授权，未修改配置。"; return 1 ;;
    esac
  fi
}

access_su_target_check() (
  local user=$1 target=$2 binary entry resolved shell
  [[ $user != "$target" ]] || { log_err '提权目标必须与 SSH 登录用户不同'; return 1; }
  access_context "$target" && access_has_password "$target" || { log_err '提权目标需要已有、可用且未锁定的本地账户密码'; return 1; }
  if [[ $target == root ]]; then
    entry=$(awk -F: '$1 == "root" { print }' "$ACCESS_PASSWD_FILE") && resolved=$(getent passwd root) || return 1
    [[ -n $entry && $entry == "$resolved" && $entry != *$'\n'* && $(cut -d: -f1,3 <<<"$entry") == root:0 ]] &&
      awk -F: '$3 == 0 { n++ } END { exit n != 1 }' "$ACCESS_PASSWD_FILE" || { log_err 'root 必须是本地与系统数据库一致的唯一 UID 0 账户'; return 1; }
    shell=$(cut -d: -f7 <<<"$entry")
    access_login_shell_ok "$shell" || { log_err 'root 没有可用的交互 shell'; return 1; }
  else
    access_sudo_can_manage "$target" || return 1
  fi
  binary=$(command -v su) && binary=$(readlink -f -- "$binary") && access_safe_path "$binary" &&
    [[ -f $binary && -x $binary && -u $binary ]] || { log_err '缺少可信的 setuid su 命令'; return 1; }
  LC_ALL=C "$binary" --help | grep -Fq -- '--pty' || { log_err 'su 需要支持 --pty，才能交互验证目标管理员的密码'; return 1; }
  access_su_pam_check
)

access_su_command() {
  local target=$1 id=$2 phase=$3
  [[ $target == root ]] || printf 'sudo -k '
  printf '/usr/local/bin/vhm access-verify %s %s' "$id" "$phase"
}

access_su_session() {
  local binary
  binary=$(command -v su) && binary=$(readlink -f -- "$binary") || return 1
  python3 - "$2" "$3" "$4" "$binary" <<'PY'
import os
import stat
import sys

source_uid, target, command, binary = sys.argv[1:]
source_uid = int(source_uid)

def process(pid):
    path = f'/proc/{pid}'
    with open(path + '/status', encoding='ascii') as stream:
        status = dict(line.split(':', 1) for line in stream if ':' in line)
    return int(status['PPid']), list(map(int, status['Uid'].split()[:2]))

pid, visited = os.getppid(), set()
try:
    while pid > 1 and pid not in visited and len(visited) < 128:
        visited.add(pid)
        parent, identity = process(pid)
        executable = f'/proc/{pid}/exe'
        try:
            matches = os.path.samefile(executable, binary)
        except OSError:
            matches = False
        if matches:
            info = os.stat(executable)
            with open(f'/proc/{pid}/cmdline', 'rb') as stream:
                arguments = [part.decode('utf-8') for part in stream.read().rstrip(b'\0').split(b'\0')]
            caller = process(parent)[1]
            if (info.st_uid == 0 and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022 and
                    identity == [source_uid, 0] and caller == [source_uid, source_uid] and
                    len(arguments) == 6 and arguments[1:] == ['--pty', '-', target, '-c', command]):
                sys.exit(0)
            sys.exit(1)
        pid = parent
except (OSError, ValueError, UnicodeError, KeyError):
    pass
sys.exit(1)
PY
}

access_su_cutover() (
  exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || return 1
  [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < $2)) || return 1
  access_su_unprivileged "$ACCESS_USER" && access_su_target_check "$ACCESS_USER" "$1" &&
    access_single_apply "$ACCESS_USER" && access_single_expect "$ACCESS_USER" && ssh_reload
)

access_su_setup() (
  local user=$1 target=${2:-} temp_dir keytmp='' newga='' path original_root root_now setting before after ACCESS_DEADLINE
  if access_active || access_single_user >/dev/null 2>&1; then
    log_err '已有活动的普通管理员或唯一 SSH 用户方案，请先在 [26] 回滚原迁移。'
    return 1
  fi
  access_set_user "$user" && access_su_unprivileged "$user" || return 1
  access_has_password "$user" || { log_err "$user 尚无可用账户密码，请先通过 [04] 设置密码"; return 1; }
  title '普通用户 SSH 三因素登录；通过 su 切换管理员'
  if [[ -z $target ]]; then
    while :; do
      read_user_input '提权目标账户（root 或已有 sudo 权限的管理员，默认 root）: ' target || return "$(_ssh_input_status "$?" 0)"
      target=${target:-root}
      if access_su_target_check "$user" "$target"; then break; fi
      [[ ${VH_MENU_MODE:-0} == 1 ]] || return 1
    done
  else
    access_su_target_check "$user" "$target" || return 1
  fi
  ga_install && access_ssh_preflight "$user" && access_single_preflight "$user" || return "$?"
  time_synced || { log_err '先确认系统时间已同步，再启用 TOTP'; return 1; }
  for path in "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE"; do access_safe_path "$path" || return 1; done
  temp_dir=$(mktemp -d) || return 1
  trap 'rm -rf -- "$temp_dir"' EXIT
  if [[ ! -s $ACCESS_KEY_FILE ]]; then
    keytmp="$temp_dir/authorized_keys"
    access_read_public_key "$user" "$keytmp" || return "$?"
  else
    ssh-keygen -lf "$ACCESS_KEY_FILE" || { log_err '已有受管公钥无效，请先人工核对'; return 1; }
  fi
  if [[ ! -f $ACCESS_GA_FILE ]]; then
    newga=$(GA_FILE="$temp_dir/totp" GA_ACCOUNT="$user" ga_bind_new) || return "$?"
  fi
  echo "SSH 仅允许 $user：密钥 + 该用户账户密码 + TOTP。不会授予 sudo。"
  echo "登录后使用 su - $target，输入 $target 的账户密码。已有 sudo、su 和 common-auth 配置保留。"
  echo '先保留原 SSH 入口；新连接通过 SSH 和 su 验证后，才限制入口并关闭 root SSH。'
  echo '限制生效后，其他账户的 SSH、SFTP 和依赖 SSH 的任务均不能新建连接；现有会话保留。'
  echo '两个阶段均须建立新连接并完成提权验证；取消、超时或保护期重启自动回滚。'
  VH_ASSUME_YES=0 confirm_yes '已打开 VPS 应急控制台并保留当前窗口，开始迁移？' || return "$(_ssh_input_status "$?" 0)"
  access_su_unprivileged "$user" && access_su_target_check "$user" "$target" || return 1
  original_root=$(sshd_eff_for root) || return 1
  change_begin "仅 $user 可 SSH 三因素登录；无 sudo；su 到 $target；关闭其他 SSH 入口" sshd || return 1
  if ! { access_profile_track "$user" && change_track "$ACCESS_KEY_FILE" && change_track "$ACCESS_GA_FILE" &&
    printf 'su\n' >"$CHG_DIR/access-kind" && printf '%s\n' "$target" >"$CHG_DIR/access-target" &&
    { [[ $target == root ]] || access_record_admin_dependency "$target"; }; }; then
    change_status rolled_back
    log_err '无法完整保存配置，未开始迁移'
    return 1
  fi
  ACCESS_DEADLINE=$((SECONDS + GUARD_SECONDS))
  guard_start || return 1
  if ! (
    exec 7>"$CHG_DIR/.lock" && flock -w 5 7 || exit 1
    [[ $(cat "$CHG_DIR/status") == pending ]] && ((SECONDS < ACCESS_DEADLINE)) || exit 1
    install -d -o root -g root -m 755 "$ACCESS_KEYS_DIR" &&
      install -d -o root -g root -m 700 "$ACCESS_SECRETS_DIR" "$ACCESS_SECRETS_DIR/$user" &&
      { [[ -z $keytmp ]] || install -o root -g root -m 644 "$keytmp" "$ACCESS_KEY_FILE"; } &&
      { [[ -z $newga ]] || install -o root -g root -m 600 "$newga" "$ACCESS_GA_FILE"; } &&
      access_ssh_apply "$user" && access_ssh_expect "$user"
  ); then guard_abort; return 1; fi
  root_now=$(sshd_eff_for root) || { guard_abort; return 1; }
  for setting in authenticationmethods passwordauthentication pubkeyauthentication kbdinteractiveauthentication permitrootlogin allowusers denyusers; do
    before=$(awk -v key="$setting" '$1 == key { $1=""; sub(/^ /, ""); print }' <<<"$original_root")
    after=$(awk -v key="$setting" '$1 == key { $1=""; sub(/^ /, ""); print }' <<<"$root_now")
    [[ $before == "$after" ]] || { log_err '第一阶段改变了 root 的 SSH 入口，正在回滚'; guard_abort; return 1; }
  done
  if ssh_reload && access_wait_verify login su && access_admin_confirm_cutover && access_su_cutover "$target" "$ACCESS_DEADLINE" && access_wait_verify final su; then :; else
    local rc=$?
    guard_abort
    return "$rc"
  fi
  guard_confirm "$ACCESS_DEADLINE" || return 1
  log_ok "仅 $user 可通过 SSH 三因素登录；该用户无 sudo；可使用目标密码 su - $target。恢复入口请在 [26] 回滚。"
)
