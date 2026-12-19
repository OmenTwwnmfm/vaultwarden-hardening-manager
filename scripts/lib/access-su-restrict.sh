# shellcheck shell=bash

access_su_restrict() {
  python3 - "$1" "${PAM_SU:-/etc/pam.d/su}" "${PAM_SU_L:-/etc/pam.d/su-l}" "$(_access_sudo_owner_uid)" <<'PY'
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

operation, su, login, owner = sys.argv[1:]
owner = int(owner)
marker = '# vhm root-password sudo: deny su from non-root callers\n'
rule = 'auth requisite pam_succeed_if.so quiet use_uid uid = 0\n'
prefix = marker + rule

def checked(path):
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+', str(path)) or any(part in ('.', '..') for part in str(path).split('/')):
        raise ValueError('su PAM 路径无效')
    for current in (*reversed(path.parents), path):
        info = current.lstat()
        sticky = info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, owner) or (info.st_mode & 0o022 and not sticky):
            raise ValueError('su PAM 路径不安全：' + str(current))
    if not path.is_file() or path.stat().st_uid != owner or path.stat().st_nlink != 1:
        raise ValueError('su PAM 不是可信普通文件')
    return path.read_text(encoding='utf-8')

try:
    if operation not in ('check', 'apply', 'verify'):
        raise ValueError('未知 su 限制操作')
    paths = [Path(su), Path(login)]
    if paths[0].parent != paths[1].parent or [path.name for path in paths] != ['su', 'su-l']:
        raise ValueError('su 和 su-l 必须使用同目录的标准服务名')
    contents = []
    for path in paths:
        content = checked(path)
        managed = content.startswith(prefix)
        if operation == 'verify' and not managed:
            raise ValueError('su 的普通用户禁用规则缺失或已漂移')
        base = content[len(prefix):] if managed else content
        auth = []
        for raw in base.splitlines():
            line = ' '.join(raw.split('#', 1)[0].split())
            if not line:
                continue
            if '\\' in line:
                raise ValueError('不支持 su PAM 续行')
            if line.startswith('@include '):
                name = line.split()[1]
                if name == 'common-auth':
                    auth.append('auth include common-auth')
                elif name in ('common-account', 'common-session', 'common-session-noninteractive', 'common-password'):
                    category = name.split('-')[1]
                    for included in checked(path.parent / name).splitlines():
                        included = included.split('#', 1)[0].strip()
                        if included and not re.match(r'^-?' + category + r'\s', included):
                            raise ValueError('su 非认证 include 含额外路径')
                else:
                    raise ValueError('未知 su PAM include')
            elif re.match(r'^-?auth\s', line):
                auth.append(line.replace('auth substack ', 'auth include ', 1))
            elif not re.match(r'^-?(account|session|password)\s', line):
                raise ValueError('未知 su PAM 配置')
        if auth != ['auth sufficient pam_rootok.so', 'auth include common-auth'] and not (path.name == 'su-l' and auth == ['auth include su']):
            raise ValueError('su PAM 不是标准栈，拒绝自动改写')
        contents.append((path, prefix + base))
    if operation == 'apply':
        for path, content in contents:
            descriptor, temporary = tempfile.mkstemp(prefix='.vhm-su-', dir=path.parent)
            try:
                with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
                    stream.write(content)
                    stream.flush()
                    os.fchmod(stream.fileno(), 0o644)
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
except (OSError, ValueError, UnicodeError) as error:
    print('su 限制拒绝：' + str(error), file=sys.stderr)
    sys.exit(1)
PY
}
