# shellcheck shell=bash

vh_path_trusted() {
  vh_paths_trusted "${2:-file}" "$1"
}

vh_prepare_environment_paths() {
  VH_STATE=${VH_STATE:-/var/lib/vaultwarden-hardening}
  if [[ -z ${VH_LOG:-} || $VH_LOG == /var/log/vaultwarden-hardening.log ]]; then
    VH_LOG=$VH_STATE/manager.log
  fi
}

vh_paths_trusted() {
  local kind=$1 path metadata owner mode count=0
  shift
  local paths=()
  local -A seen=()
  for path in "$@"; do
    [[ $path == /* && $path != *[[:cntrl:]]* && $path != *'/../'* && $path != */.. &&
      $path != *'/./'* && $path != */. && $path != *'//'* && ( $path == / || $path != */ ) ]] || return 1
    [[ $kind != file || ( -f $path && ! -L $path ) ]] || return 1
    while :; do
      [[ -z ${seen[$path]:-} ]] || break
      seen[$path]=1
      [[ ! -L $path ]] || return 1
      if [[ -e $path ]]; then
        paths+=("$path")
      elif [[ $kind == file ]]; then
        return 1
      fi
      [[ $path != / ]] || break
      [[ ${VHM_TEST_MODE:-0} != 1 || $kind != file ]] || break
      path=${path%/*}
      [[ -n $path ]] || path=/
    done
  done
  ((${#paths[@]})) || return 0
  metadata=$(stat -c '%u %a' -- "${paths[@]}") || return 1
  while read -r owner mode; do
    [[ $owner == 0 || ( ${VHM_TEST_MODE:-0} == 1 && $owner == "$EUID" ) ]] || return 1
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
    count=$((count + 1))
  done <<<"$metadata"
  ((count == ${#paths[@]}))
}

vh_validate_environment() {
  [[ ${VHM_TEST_MODE:-0} != 1 ]] || return 0
  local name value
  for name in VH_CONF VH_STATE VH_LOG VH_LOCK VH_CHANGES SSHD_CONFIG SSHD_DROPIN SSH_SOCKET_DROPIN \
    PAM_SSHD GA_FILE ROOT_KEYS ACCESS_STATE ACCESS_KEYS_DIR ACCESS_SECRETS_DIR PAM_ACCESS_SSH PAM_ACCESS_LEGACY \
    F2B_JAIL SYSCTL_FILE AUTO_UPGRADES VBM_CONF VBM_WORKER F2B_SYNC_PATH F2B_SYNC_SERVICE F2B_SYNC_TIMER \
    GUARD_BOOT_UNIT PAM_SUDO PAM_SUDO_I PAM_ACCESS_SUDO PAM_COMMON_AUTH SUDOERS_MAIN SUDOERS_DIR \
    SUDOERS_ACCESS NSSWITCH_CONF SUDO_CONF ACCESS_PASSWD_FILE ACCESS_SHELLS_FILE ACCESS_PROFILES_STATE \
    PAM_PROFILE_PREFIX PAM_SU PAM_SU_L UFW_DIR SSHD_BIN; do
    value=${!name:-}
    [[ -n $value ]] || continue
    vh_path_trusted "$value" target || {
      printf '错误：环境路径 %s 未通过 root 属主、权限或符号链接检查；任意路径仅可用于 VHM_TEST_MODE=1 隔离测试。\n' "$name" >&2
      return 1
    }
    [[ ! -e $value || -f $value || -d $value ]] || return 1
  done
}
