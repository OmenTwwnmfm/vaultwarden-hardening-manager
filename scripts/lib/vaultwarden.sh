# shellcheck shell=bash
# shellcheck disable=SC2034
# Vaultwarden 实例识别、配置读写与备份提示；由 vh-common.sh 加载，不要单独执行

# ---------- Vaultwarden 实例 ----------
VW_READ_SNAPSHOT=0
VW_CFG_READY=0
declare -A VW_INSPECT_DATA=() VW_CFG_DATA=()

vw_inspect_read() {
  local container inspected field offset key
  local -A seen=()
  local records=()
  if [[ $VW_READ_SNAPSHOT == 1 && $# == 1 && ${VW_INSPECT_DATA[$1:present]:-} == 1 ]]; then return 0; fi
  inspected=$(vh_docker inspect "$@" 2>/dev/null) || return $?
  mapfile -d '' -t records < <(printf '%s' "$inspected" | python3 -c '
import json, sys
try:
    rows = []
    data = json.load(sys.stdin)
    if not isinstance(data, list):
        raise ValueError()
    for item in data:
        config, state = item["Config"], item["State"]
        source = "".join(mount["Source"] for mount in item["Mounts"] if mount["Destination"] == "/data")
        health = state.get("Health", {}).get("Status", "")
        row = [item["Id"], item["Name"].removeprefix("/"), source, config["Image"],
               "\n".join(config.get("Env") or []), state["Status"], health]
        if not all(isinstance(value, str) and "\0" not in value for value in row):
            raise ValueError()
        rows.extend(row)
    sys.stdout.write("\0".join(rows + ["VHM_INSPECT_OK"]) + "\0")
except (ValueError, KeyError, TypeError, AttributeError):
    sys.exit(1)
')
  ((${#records[@]} > 0 && (${#records[@]} - 1) % 7 == 0)) || return 1
  [[ ${records[-1]} == VHM_INSPECT_OK ]] || return 1
  local fields=(id name source image env state health)
  for ((offset = 0; offset < ${#records[@]} - 1; offset += 7)); do
    for container in "${records[offset]}" "${records[offset + 1]}"; do
      [[ -n $container ]] || return 1
      VW_INSPECT_DATA[$container:present]=1
      seen[$container]=1
      for key in "${!fields[@]}"; do
        field=${fields[key]}
        VW_INSPECT_DATA[$container:$field]=${records[offset + key]}
      done
    done
  done
  for container in "$@"; do [[ ${seen[$container]:-} == 1 ]] || return 1; done
}

vw_cfg_snapshot() {
  local records=() offset
  VW_CFG_DATA=()
  VW_CFG_READY=1
  mapfile -d '' -t records < <(python3 - "$VW_DATA_DIR/config.json" <<'PY' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        data = json.load(stream)
    values = []
    for key, value in data.items():
        if value is not None:
            text = str(value).lower() if isinstance(value, bool) else str(value)
            if "\0" not in key:
                values.extend([key, text.replace("\0", "")])
    sys.stdout.write("\0".join(values + ["VHM_CONFIG_OK"]) + "\0")
except (OSError, ValueError, AttributeError):
    sys.exit(1)
PY
)
  ((${#records[@]} > 0 && ${#records[@]} % 2 == 1)) || return 0
  [[ ${records[-1]} == VHM_CONFIG_OK ]] || return 0
  for ((offset = 0; offset < ${#records[@]} - 1; offset += 2)); do
    VW_CFG_DATA[cfg:${records[offset]}]=${records[offset + 1]}
  done
}

# 敏感路径：SQLite WAL/SHM 会重建，通过收紧数据目录保护；不单独改模式。
vw_permissions_names() {
  printf '%s\n' db.sqlite3 config.json rsa_key.pem rsa_key.pub.pem rsa_key.der rsa_key.pub.der attachments sends
}

vw_sensitive_paths() {
  local d=${1:-${VW_DATA_DIR:-}} name
  [[ -n "$d" && -d "$d" ]] || return 0
  printf '%s\n' "$d"
  while IFS= read -r name; do
    [[ -e "$d/$name" || -L "$d/$name" ]] && printf '%s\n' "$d/$name"
  done < <(vw_permissions_names)
  return 0
}

# 实例识别：以 /data 主机挂载路径作为身份；多候选或缺失即停止
detect_instance() {
  local wanted=${1:-}
  local ids=()
  local listing
  listing=$(vh_docker ps -a --no-trunc --format '{{.ID}}' 2>/dev/null) || { log_err '无法列出 Docker 容器（失败或超时）'; return 2; }
  [[ -z $listing ]] || mapfile -t ids <<<"$listing"
  local cands=() id src name img
  if ((${#ids[@]})); then vw_inspect_read "${ids[@]}" || return 2; fi
  for id in "${ids[@]}"; do
    src=${VW_INSPECT_DATA[$id:source]}
    [[ -n "$src" ]] || continue
    img=${VW_INSPECT_DATA[$id:image]}
    [[ ${img,,} == *vaultwarden* ]] || continue
    name=${VW_INSPECT_DATA[$id:name]}
    name=${name#/}
    cands+=("$name|$src")
  done
  if [[ -n $wanted ]]; then
    local c match=''
    if [[ $wanted == /* && -d $wanted ]]; then
      for c in "${cands[@]}"; do
        [[ $wanted -ef ${c#*|} ]] || continue
        if [[ -n $match ]]; then
          log_err "多个 Vaultwarden 容器共用数据目录 $wanted，无法自动选择"
          return 2
        fi
        match=$c
      done
    fi
    if [[ -n $match ]]; then
      VW_CONTAINER=${match%%|*}
      VW_DATA_DIR=${match#*|}
      return 0
    fi
    log_err "数据目录 $wanted 未找到对应容器，停止（不猜测）"
    return 2
  fi
  case ${#cands[@]} in
    0) log_err "未发现挂载 /data 的 Vaultwarden 容器"; return 2 ;;
    1) VW_CONTAINER=${cands[0]%%|*}; VW_DATA_DIR=${cands[0]#*|}; return 0 ;;
    *) log_err "发现多个候选实例，请在 $VH_CONF 中指定 VW_DATA_DIR："; printf '  %s\n' "${cands[@]}" >&2; return 2 ;;
  esac
}

load_instance() {
  VW_DATA_DIR=$(conf_get VW_DATA_DIR || true)
  VW_CONTAINER=$(conf_get VW_CONTAINER || true)
  if [[ -z "$VW_DATA_DIR" ]]; then
    detect_instance || return $?
  elif [[ ! -d "$VW_DATA_DIR" ]]; then
    log_err "已确认的数据目录 $VW_DATA_DIR 不存在，停止"
    return 2
  elif [[ -z "$VW_CONTAINER" ]]; then
    detect_instance "$VW_DATA_DIR" || return $?
  else
    # 已保存的配对也要复检挂载关系：容器名可能被其他应用复用，
    # 若它没有把该目录挂载为 /data，按数据目录重新识别而不是直接信任。
    local mounted status=0
    vw_inspect_read "$VW_CONTAINER" || status=$?
    if ((status != 0)); then
      if [[ $status == 124 || $status == 137 ]]; then
        log_err '检查 Vaultwarden 容器超时，请检查 Docker 服务后重试'
        return 2
      fi
      detect_instance "$VW_DATA_DIR" || return $?
      return 0
    fi
    mounted=${VW_INSPECT_DATA[$VW_CONTAINER:source]}
    if [[ "$mounted" != "$VW_DATA_DIR" ]]; then
      log_warn "已保存的容器 $VW_CONTAINER 未把 $VW_DATA_DIR 挂载为 /data，按数据目录重新识别"
      detect_instance "$VW_DATA_DIR" || return $?
    fi
  fi
}

vw_env_snapshot() {
  VW_ENV_SNAPSHOT_CONTAINER=''
  vw_inspect_read "$VW_CONTAINER" || {
    log_err '无法读取 Vaultwarden 容器配置（失败或超时）'
    return 1
  }
  VW_ENV_SNAPSHOT=${VW_INSPECT_DATA[$VW_CONTAINER:env]}
  VW_ENV_SNAPSHOT_CONTAINER=$VW_CONTAINER
  if [[ $VW_READ_SNAPSHOT == 1 ]]; then vw_cfg_snapshot; fi
}

vw_env() { # 读取容器环境变量（只读）
  local environment
  if [[ ${VW_ENV_SNAPSHOT_CONTAINER:-} == "$VW_CONTAINER" && ${VW_ENV_SNAPSHOT+x} ]]; then
    environment=$VW_ENV_SNAPSHOT
  else
    environment=$(vh_docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$VW_CONTAINER" 2>/dev/null) || return $?
  fi
  sed -nE "s/^$1=(.*)$/\1/p" <<<"$environment" | tail -n1
}

vw_cfg() { # 读取 /data/config.json 键（/admin 保存的设置，优先于环境变量）
  if [[ $VW_READ_SNAPSHOT == 1 && $VW_CFG_READY == 1 ]]; then
    [[ ${VW_CFG_DATA[cfg:$1]+present} ]] || return 1
    printf '%s\n' "${VW_CFG_DATA[cfg:$1]}"
    return 0
  fi
  local f="$VW_DATA_DIR/config.json"
  [[ -r "$f" ]] || return 1
  python3 - "$f" "$1" <<'PY' 2>/dev/null
import json, sys
try:
    v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2])
except Exception:
    sys.exit(1)
if v is None:
    sys.exit(1)
print(str(v).lower() if isinstance(v, bool) else v)
PY
}

vw_cfg_has() { vw_cfg "$1" >/dev/null; }

vw_eff() { # 有效值：config.json > 环境变量 > 默认
  local k_cfg=$1 k_env=$2 def=$3 v
  if v=$(vw_cfg "$k_cfg"); then printf '%s\n' "$v"; return; fi
  v=$(vw_env "$k_env")
  if [[ -n $v ]]; then
    # DOMAIN 的子路径区分大小写。保留环境变量提供的地址。
    [[ $k_env == DOMAIN ]] || v=${v,,}
    printf '%s\n' "$v"
    return
  fi
  echo "$def"
}

vw_src() { # 有效值来源：config.json / 环境变量 / 默认值
  if vw_cfg_has "$1"; then echo config.json; elif [[ -n $(vw_env "$2") ]]; then echo 环境变量; else echo 默认值; fi
}

# 后台令牌状态：off（关闭）/ notoken（免令牌，危险）/ argon2 / plain
vw_admin_state() {
  local tok
  if [[ $(vw_eff disable_admin_token DISABLE_ADMIN_TOKEN false) == true ]]; then
    echo notoken
    return
  fi
  if ! tok=$(vw_cfg admin_token); then tok=$(vw_env ADMIN_TOKEN); fi
  tok=${tok//[[:space:]]/}
  if [[ -z $tok ]]; then echo off; elif [[ $tok == '$argon2'* ]]; then echo argon2; else echo plain; fi
}

vw_health_wait() { # 最多等待 120 秒，直到容器 healthy（无健康检查时执行 /healthcheck.sh）
  local st deadline=$((SECONDS + 120)) remaining status
  while ((SECONDS < deadline)); do
    remaining=$((deadline - SECONDS))
    ((remaining <= 10)) || remaining=10
    st=$(vh_bounded "$remaining" docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$VW_CONTAINER" 2>/dev/null) || return 1
    case $st in
      healthy) return 0 ;;
      running)
        remaining=$((deadline - SECONDS))
        ((remaining > 0)) || break
        ((remaining <= 30)) || remaining=30
        if vh_bounded "$remaining" docker exec "$VW_CONTAINER" /healthcheck.sh >/dev/null 2>&1; then
          return 0
        else
          status=$?
          [[ $status != 124 && $status != 137 ]] || return 1
        fi
        ;;
    esac
    remaining=$((deadline - SECONDS))
    ((remaining > 0)) || break
    ((remaining <= 2)) || remaining=2
    sleep "$remaining"
  done
  return 1
}

vw_restart_check() {
  log_info "重启容器 $VW_CONTAINER 并等待健康检查……"
  vh_bounded 120 docker restart "$VW_CONTAINER" >/dev/null || return 1
  vw_health_wait
}

vw_config_path() { # 只接受已识别的数据目录中的常规配置文件
  local dir=$1 canonical
  canonical=$(realpath -ms -- "$dir") || return 1
  if [[ $dir != /* || $canonical == / || ! -d $canonical || $canonical == *[[:cntrl:]]* ||
    $(realpath -e -- "$dir") != "$canonical" ]]; then
    log_err "无法确认 Vaultwarden 数据目录，未修改 config.json"
    return 1
  fi
  local path=$canonical/config.json
  if [[ -L $path || ( -e $path && ( ! -f $path || $(stat -c %h -- "$path") != 1 ) ) ]] ||
    { [[ -e $path ]] && mountpoint -q -- "$path"; }; then
    log_err "config.json 是链接、挂载点或非常规文件，拒绝修改"
    return 1
  fi
  printf '%s\n' "$path"
}

vw_config_restore() { # 专用恢复：避免固定临时文件名；目标是已核对的 config.json
  local record=$1 path=$2 n existed mode owner saved_path tmp rc=0
  IFS=$'\t' read -r n existed mode owner saved_path <"$record/files.tsv" || return 1
  [[ $n == 1 && $saved_path == /* ]] || return 1
  case $existed in
    0) rm -f -- "$path" ;;
    1)
      [[ $mode =~ ^[0-7]{1,4}$ && $owner =~ ^[0-9]+:[0-9]+$ ]] || return 1
      [[ -f $record/files/$n && ! -L $record/files/$n ]] || return 1
      tmp=$(mktemp -- "${path%/*}/.config.json.restore.XXXXXX") || return 1
      { cp -a -- "$record/files/$n" "$tmp" && mv -fT -- "$tmp" "$path"; } || rc=1
      if ((rc)); then rm -f -- "$tmp"; fi
      return "$rc" ;;
    *) return 1 ;;
  esac
}

# 写入 config.json：标准输入每行「键<TAB>JSON 值」，值为 __DELETE__ 时删除该键。
# 原子替换，权限 600，属主沿用原文件或数据目录。
# 注意：python3 的脚本本身来自 heredoc（占用标准输入），所以更新内容经环境变量传入，
# 不放在命令行参数里（避免哈希出现在 ps 中）。
vw_config_write() {
  local updates path
  path=$(vw_config_path "$VW_DATA_DIR") || return 1
  updates=$(cat)
  VH_UPDATES="$updates" python3 - "$path" <<'PY'
import json, os, stat, sys, tempfile
path = sys.argv[1]
data = {}
before = None

def identity(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns

try:
    try:
        original = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        st = os.stat(os.path.dirname(path))
    else:
        with os.fdopen(original, encoding="utf-8") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("不是独立的常规文件")
            before = identity(st)
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("顶层不是 JSON 对象")
except (OSError, ValueError) as exc:
    sys.exit(f"[错误] 无法读取 {path}：{exc}")
for line in os.environ.get("VH_UPDATES", "").splitlines():
    if not line.strip():
        continue
    key, _, raw = line.partition("\t")
    if raw == "__DELETE__":
        data.pop(key, None)
    else:
        try:
            data[key] = json.loads(raw)
        except ValueError:
            sys.exit(f"[错误] {key} 的值不是合法 JSON")
tmp = None
try:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".config.json.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
        os.fchown(fh.fileno(), st.st_uid, st.st_gid)
    try:
        current = identity(os.lstat(path))
    except FileNotFoundError:
        current = None
    if current != before:
        raise ValueError("配置在写入前已被其他操作修改，请重试")
    os.replace(tmp, path)
    tmp = None
except (OSError, ValueError) as exc:
    sys.exit(f"[错误] 无法写入 config.json：{exc}")
finally:
    if tmp is not None:
        os.unlink(tmp)
PY
}

# ---------- vbm 状态与备份提示 ----------
vbm_installed() { [[ -f "$VBM_CONF" && -f "$VBM_WORKER" ]]; }

vbm_uninstalled() {
  [[ ! -e $VBM_CONF && ! -L $VBM_CONF && ! -e $VBM_WORKER && ! -L $VBM_WORKER ]] &&
    ! command -v vbm >/dev/null 2>&1
}

vbm_status() {
  if vbm_installed; then
    printf '已安装'
  elif vbm_uninstalled; then
    printf '未安装'
  else
    printf '安装不完整'
  fi
}

vw_backup_reminder() {
  printf '%s\n' '建议先前往 vbm 手动备份数据，等备份或恢复结束后再继续。vhm 不会自动备份。'
}

# vw_apply 描述 更新行（格式见 vw_config_write）。vhm 只记录本地变更，再写入并检查；失败自动回滚。
vw_apply() {
  local desc=$1 updates=$2 rc=0 config current
  load_instance || return 1
  config=$(vw_config_path "$VW_DATA_DIR") || return 1
  if ! load_instance || ! current=$(vw_config_path "$VW_DATA_DIR") || [[ $current != "$config" ]]; then
    log_err "修改前复核 Vaultwarden 配置路径失败，本次未修改"
    return 1
  fi
  change_begin "$desc" vw || return 1
  if ! change_track "$config" || ! printf '%s\n' "$updates" | vw_config_write; then
    change_status rolled_back
    return 1
  fi
  if vw_restart_check; then
    change_status applied
    log_ok "$desc：已生效（变更 $CHG_ID，可在 [26] 回滚）"
  else
    log_err "$desc 失败，正在恢复原配置……"
    change_rollback "$CHG_ID" || log_err "未能恢复原配置，请核对上述错误并在 [26] 重试"
    rc=1
  fi
  return $rc
}

# DOMAIN is a public HTTPS base URL. Keep validation in the shared library so
# the interactive menu and post-checkup actions use the same guardrails.
vw_domain_validate() {
  VH_DOMAIN="$1" python3 - <<'PY'
import ipaddress
import os
import re
import sys
import unicodedata
from urllib.parse import urlsplit

value = os.environ['VH_DOMAIN']
try:
    if (not value or any(c.isspace() or unicodedata.category(c) in ('Cc', 'Cf') for c in value)
            or any(c in value for c in ('?', '#', '\\'))):
        raise ValueError
    parsed = urlsplit(value)
    if parsed.scheme.lower() != 'https' or not parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError
    if parsed.netloc.endswith(':') or re.search(r'%(?![0-9A-Fa-f]{2})', parsed.path):
        raise ValueError
    host = parsed.hostname
    port = parsed.port
    if not host or '%' in host or (port is not None and not 1 <= port <= 65535):
        raise ValueError
    # Accept DNS names, IDNs and IP literals, while rejecting malformed hosts.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        ascii_host = host.encode('idna').decode('ascii')
        labels = (ascii_host[:-1] if ascii_host.endswith('.') else ascii_host).split('.')
        if len(ascii_host) > 254 or any(
            not label or len(label) > 63 or label.startswith('-') or label.endswith('-') or
            not all(ch.isalnum() or ch == '-' for ch in label)
            for label in labels
        ):
            raise ValueError
except (ValueError, UnicodeError):
    sys.exit('[错误] DOMAIN 必须是有效的 https:// 主机地址；不能包含用户名、密码、查询参数或片段')
PY
}

vw_domain_display() { # 已保存的旧值可能含有账号、令牌或终端控制字符
  if [[ -z $1 ]]; then
    printf '%s\n' '未设置'
  elif vw_domain_validate "$1" >/dev/null 2>&1; then
    printf '%s\n' "$1"
  else
    printf '%s\n' '不是有效的 HTTPS 地址'
  fi
}

# Caller is responsible for confirmation. This is shared with checkup's
# optional per-item action; vw_apply supplies the reminder, change record and rollback.
vw_domain_set() {
  local domain=$1 json
  vw_domain_validate "$domain" || return 1
  json=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "$domain") || return 1
  vw_apply "设置 Vaultwarden DOMAIN" "$(printf 'domain\t%s' "$json")"
}

# Delete the config.json override and let Vaultwarden fall back to the 1Panel
# environment variable (or its built-in default). The caller must explain this.
vw_domain_reset() {
  vw_apply "移除 DOMAIN 的 config.json 覆盖" $'domain\t__DELETE__'
}

# 核对 Docker 声明的挂载与运行进程实际看到的数据目录。使用宿主机视角的 FSUID，
# 容器内新起的 exec 进程的 UID 不一定等于 Vaultwarden 的 UID。
vw_permissions_runtime_identity() {
  local inspected
  inspected=$(vh_docker inspect --type container -f '{"pid":{{.State.Pid}},"image":{{json .Config.Image}},"mounts":{{json .Mounts}}}' "$VW_CONTAINER" 2>/dev/null) || {
    log_err "无法检查 Vaultwarden 容器及其 /data 挂载"
    return 1
  }
  VH_PERMISSIONS_INSPECT="$inspected" python3 - "$VW_DATA_DIR" <<'PY'
import json
import os
import stat
import sys

try:
    metadata = json.loads(os.environ['VH_PERMISSIONS_INSPECT'])
    mounts = [m for m in metadata['mounts'] if m['Destination'] == '/data']
    if ('vaultwarden' not in metadata['image'].lower() or len(mounts) != 1 or
            mounts[0]['Source'] != sys.argv[1] or not mounts[0]['RW'] or
            mounts[0]['Type'] not in ('bind', 'volume')):
        raise ValueError('容器未将所选目录以可写方式挂载为 Vaultwarden /data')
    if any(m['Destination'].startswith('/data/') for m in metadata['mounts']):
        raise ValueError('容器 /data 下含有额外挂载')
    pid = metadata['pid']
    if type(pid) is not int or pid <= 0:
        raise ValueError('Vaultwarden 容器未运行')
    proc_fd = os.open('/proc/' + str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.path.basename(os.readlink('exe', dir_fd=proc_fd)) != 'vaultwarden':
            raise ValueError('容器主进程不是可确认的 Vaultwarden 进程')
        data = os.stat('root/data', dir_fd=proc_fd, follow_symlinks=False)
        with os.fdopen(os.open('environ', os.O_RDONLY, dir_fd=proc_fd), 'rb') as stream:
            folders = [part[12:] for part in stream.read().split(b'\0') if part.startswith(b'DATA_FOLDER=')]
        folder = os.fsdecode(folders[0]) if len(folders) == 1 else 'data'
        if len(folders) > 1 or not folder:
            raise ValueError('无法确定运行进程使用的 DATA_FOLDER')
        used = os.stat('root/' + folder.lstrip('/') if folder.startswith('/') else 'cwd/' + folder,
                       dir_fd=proc_fd)
        if not stat.S_ISDIR(data.st_mode) or not os.path.samestat(data, used):
            raise ValueError('运行进程使用的数据目录不是 /data')
        with os.fdopen(os.open('status', os.O_RDONLY, dir_fd=proc_fd), encoding='utf-8') as stream:
            uid = next(int(line.split()[4]) for line in stream if line.startswith('Uid:'))
        print(json.dumps([uid, data.st_dev, data.st_ino]))
    finally:
        os.close(proc_fd)
except (OSError, KeyError, ValueError, IndexError, StopIteration, TypeError) as exc:
    sys.exit('[错误] 无法核实 Vaultwarden 运行身份或数据目录，未修改权限：' + str(exc))
PY
}

# 用目录描述符定位每个对象，并在首次 chmod 之前保存完整的权限记录。
# 回滚先核对整组对象，再恢复原模式，保持可重复执行。
vw_permissions_change() {
  local action=$1 record_dir=$2 runtime=${3:-} names=()
  mapfile -t names < <(vw_permissions_names)
  python3 - "$action" "${VW_DATA_DIR:-}" "$record_dir" "$runtime" "${names[@]}" <<'PY'
import json
import os
import stat
import sys
import tempfile
from contextlib import ExitStack

action, root_path, record_dir, runtime, *names = sys.argv[1:]
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DIR_FLAGS = FILE_FLAGS | os.O_DIRECTORY
PIN_FLAGS = os.O_PATH | os.O_NOFOLLOW
manifest_path = os.path.join(record_dir, 'permissions.json')

def open_root(path):
    parts = path.split('/')[1:]
    if not path.startswith('/') or not parts or any(part in ('', '.', '..') for part in parts):
        raise ValueError('数据目录必须是非根的绝对路径，且不能包含空段、. 或 ..')
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in parts:
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise

def mount_id(fd):
    with open('/proc/self/fdinfo/' + str(fd), encoding='ascii') as stream:
        return next(line.split()[1] for line in stream if line.startswith('mnt_id:'))

def identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IFMT(info.st_mode)]

def validate_type(name, info):
    if name in ('', 'attachments', 'sends'):
        if stat.S_ISDIR(info.st_mode):
            return
    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        return
    raise ValueError(f'{name or "数据目录"} 的类型不符，或存在符号链接、硬链接')

def pin_child(stack, root_fd, root_mount, name, allow_missing=False):
    try:
        pinned = os.open(name, PIN_FLAGS, dir_fd=root_fd)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    try:
        before = os.fstat(pinned)
        validate_type(name, before)
        if mount_id(pinned) != root_mount:
            raise ValueError(f'{name} 是独立挂载点')
        # O_PATH 不会打开设备或管道。确认类型后通过 /proc 重开同一对象，
        # 即使原名称已被替换，chmod 也只能落在这个已核验的对象上。
        fd = os.open('/proc/self/fd/' + str(pinned), os.O_RDONLY | os.O_NONBLOCK)
    finally:
        os.close(pinned)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    validate_type(name, info)
    if identity(info) != identity(before) or info.st_mode != before.st_mode:
        raise ValueError(f'{name} 在权限检查中被替换或修改')
    return fd, info

def validate_entry(fd, entry, modes):
    name = entry['name']
    info = os.fstat(fd)
    validate_type(name, info)
    if identity(info) != entry['identity']:
        raise ValueError(f'{name or "数据目录"} 已被替换或变更属主')
    if stat.S_IMODE(info.st_mode) not in modes:
        raise ValueError(f'{name or "数据目录"} 的权限后来被修改，拒绝覆盖')
    return stat.S_IMODE(info.st_mode)

def save_record(manifest):
    if os.path.lexists(manifest_path):
        raise ValueError('本次权限记录已存在，拒绝覆盖')
    fd, temporary = tempfile.mkstemp(prefix='.permissions.', dir=record_dir)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(manifest, stream)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, manifest_path)
        record_fd = os.open(record_dir, DIR_FLAGS)
        try:
            os.fsync(record_fd)
        finally:
            os.close(record_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def get_apply_entries(stack, root_fd, root, root_mount):
    uid, dev, ino = json.loads(runtime)
    if [root.st_dev, root.st_ino] != [dev, ino]:
        raise ValueError('所选数据目录和运行进程看到的 /data 不一致')
    paths = {'': (root_fd, root)}
    for name in names:
        target = pin_child(stack, root_fd, root_mount, name, allow_missing=True)
        if target is not None:
            paths[name] = target
    if not {'db.sqlite3', 'rsa_key.pem', 'rsa_key.der'}.intersection(paths):
        raise ValueError('数据目录缺少 Vaultwarden 数据库或 RSA 私钥，无法确认目录用途')
    entries = []
    for name, (fd, info) in paths.items():
        mode = stat.S_IMODE(info.st_mode)
        required = 0o700 if stat.S_ISDIR(info.st_mode) else (0o400 if name.startswith('rsa_key.') else 0o600)
        if info.st_uid != uid or mode & required != required:
            raise ValueError(f'{name or "数据目录"} 的属主不是 Vaultwarden 运行 UID，或属主权限不足 {required:04o}')
        if mode & 0o077:
            entries.append((fd, {'name': name, 'identity': identity(info), 'mode': mode}))
    return entries

def restore_entries(stack, root_fd, root, root_mount):
    with os.fdopen(os.open(manifest_path, FILE_FLAGS), encoding='utf-8') as stream:
        manifest = json.load(stream)
    if (manifest['version'] != 1 or manifest['root'] != root_path or
            manifest['identity'] != identity(root)):
        raise ValueError('权限记录不属于当前 Vaultwarden 数据目录')
    seen = set()
    entries = []
    for entry in manifest['entries']:
        name, mode = entry['name'], entry['mode']
        if (name not in ['', *names] or name in seen or
                type(mode) is not int or not 0 <= mode <= 0o7777 or not mode & 0o077):
            raise ValueError('权限记录中的路径或原模式无效')
        seen.add(name)
        fd, _info = pin_child(stack, root_fd, root_mount, name) if name else (root_fd, root)
        validate_entry(fd, entry, (mode, mode & ~0o077))
        entries.append((fd, entry))
    return entries

try:
    with ExitStack() as stack:
        root_fd = open_root(root_path)
        stack.callback(os.close, root_fd)
        root = os.fstat(root_fd)
        if os.path.samestat(root, os.stat('/')):
            raise ValueError('拒绝操作宿主机根目录或其挂载别名')
        root_mount = mount_id(root_fd)
        if action in ('preflight', 'apply'):
            entries = get_apply_entries(stack, root_fd, root, root_mount)
            if action == 'preflight':
                for _fd, entry in entries:
                    mode = entry['mode']
                    print(f'  {mode:04o} → {mode & ~0o077:04o}  {entry["name"] or "数据目录"}')
                sys.exit(0 if entries else 3)
            save_record({'version': 1, 'root': root_path, 'identity': identity(root),
                         'entries': [entry for _fd, entry in entries]})
            for fd, entry in entries:
                mode = entry['mode']
                validate_entry(fd, entry, (mode,))
                os.fchmod(fd, mode & ~0o077)
            print('已收紧 %d 个数据路径的权限' % len(entries))
        elif action in ('restore', 'guard'):
            entries = restore_entries(stack, root_fd, root, root_mount)
            if action == 'restore':
                for fd, entry in reversed(entries):
                    mode = entry['mode']
                    if validate_entry(fd, entry, (mode, mode & ~0o077)) != mode:
                        os.fchmod(fd, mode)
                print('已恢复 %d 个数据路径的原权限' % len(entries))
        else:
            raise ValueError('未知权限操作')
except (OSError, ValueError, KeyError, IndexError, TypeError, StopIteration) as exc:
    sys.exit('[错误] Vaultwarden 数据目录权限操作失败：' + str(exc))
PY
}

vw_permissions_preflight() {
  local runtime
  runtime=$(vw_permissions_runtime_identity) || return 1
  vw_permissions_change preflight '' "$runtime"
}

vw_permissions_apply() {
  local runtime
  runtime=$(vw_permissions_runtime_identity) || return 1
  vw_permissions_change apply "$1" "$runtime"
}

vw_permissions_restore() { # [26] 可在容器停止期间恢复权限
  vw_permissions_change "${2:-restore}" "$1"
}
