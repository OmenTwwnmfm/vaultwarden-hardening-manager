#!/usr/bin/env bash
# Verify the X11 action uses the current login's config and the guarded reload path.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_LOG=/dev/null VH_ASSUME_YES=0 SSHD_CONFIG="$T/sshd_config" SSHD_DROPIN="$T/d/00-vhm.conf"
export SSH_CONNECTION='192.0.2.1 15322 192.0.2.2 2222'
mkdir -p "$T/d"
printf 'Include %s/d/*.conf\n' "$T" >"$SSHD_CONFIG"
# shellcheck source=scripts/vh-ssh.sh
source scripts/vh-ssh.sh

fail() { printf 'FAIL ssh-x11: %s\n' "$*" >&2; exit 1; }
ssh_login_user() { echo "$session_user"; }
access_user() { echo 'operator'; }
sshd_eff_for() {
  printf 'permitrootlogin no\n'
  [[ $1 == "$session_user" ]] || return 1
  if [[ ${override:-0} == 0 ]] && grep -Fxq 'X11Forwarding no' "$SSHD_DROPIN" 2>/dev/null; then
    echo 'x11forwarding no'
  else
    echo 'x11forwarding yes'
  fi
}
change_begin() { CHG_ID='test'; echo begin >>"$T/events"; }
change_track() { echo "track $1" >>"$T/events"; }
guard_start() { [[ ! -e $SSHD_DROPIN ]] && echo protect >>"$T/events"; }
guard_abort() { echo abort >>"$T/events"; rm -f -- "$SSHD_DROPIN"; }
guard_confirm() { echo confirm >>"$T/events"; }
test_ssh_change() {
  grep -Fxq 'protect' "$T/events" && grep -Fxq 'X11Forwarding no' "$SSHD_DROPIN" || return 1
  printf '%s\n' "$1" >"$T/reconnect"
}

session_user=user1
disable_x11_forwarding <<<no >/dev/null || fail '取消变更失败'
[[ ! -e $T/events && ! -e $SSHD_DROPIN ]] || fail '取消后启动了写入'
disable_x11_forwarding <<<yes >/dev/null || fail '当前普通用户配置未生效'
[[ $(<"$T/reconnect") == "ssh -o ControlMaster=no -o ControlPath=none -p 2222 $session_user@192.0.2.2" ]] || fail '未提示使用当前普通账号、新连接和原端口验证'
grep -Fxq 'confirm' "$T/events" || fail '生效且验证后没有确认保护状态'

rm -- "$SSHD_DROPIN" "$T/events" "$T/reconnect"
session_user=root
disable_x11_forwarding <<<yes >/dev/null || fail '已禁 root 直连时没有使用管理账号验证'
[[ $(<"$T/reconnect") == "ssh -o ControlMaster=no -o ControlPath=none -p 2222 $(access_user)@192.0.2.2" ]] || fail 'root 禁止登录却仍提示用 root 验证'

rm -- "$SSHD_DROPIN" "$T/events" "$T/reconnect"
if override=1 disable_x11_forwarding <<<yes >/dev/null 2>&1; then fail '被 Match 覆盖的配置竟然生效'; fi
grep -Fxq 'abort' "$T/events" || fail '生效值不符时没有回滚'
[[ ! -e $SSHD_DROPIN && ! -e $T/reconnect ]] || fail '生效值不符时保留配置或进入验证'
echo 'PASS ssh-x11'
