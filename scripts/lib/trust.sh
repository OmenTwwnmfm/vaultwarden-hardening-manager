# shellcheck shell=bash

vh_path_trusted() {
  local path=$1 kind=${2:-file} metadata owner mode
  [[ $path == /* && $path != *[[:cntrl:]]* && $path != *'/../'* && $path != */.. &&
    $path != *'/./'* && $path != */. && $path != *'//'* && ( $path == / || $path != */ ) ]] || return 1
  if [[ $kind == file ]]; then
    [[ -f $path && ! -L $path ]] || return 1
  fi
  while :; do
    [[ ! -L $path ]] || return 1
    if [[ -e $path ]]; then
      metadata=$(stat -c '%u %a' -- "$path") || return 1
      read -r owner mode <<<"$metadata"
      [[ $owner == 0 || ( ${VHM_TEST_MODE:-0} == 1 && $owner == "$EUID" ) ]] || return 1
      (( (8#$mode & 8#022) == 0 )) || return 1
    elif [[ $kind == file ]]; then
      return 1
    fi
    [[ $path != / ]] || break
    [[ ${VHM_TEST_MODE:-0} != 1 || $kind != file ]] || break
    path=$(dirname -- "$path")
  done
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
