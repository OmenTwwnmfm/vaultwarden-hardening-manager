#!/usr/bin/env bash
# Run the real menu and CLI dispatch against local probe and operation fixtures.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -f -- "$T"/*; rmdir -- "$T"' EXIT
export CHECKUP_TEST_DIR="$T" CHECKUP_TEST_REPO="$PWD"
export VHM_AUTO_UPDATE_CHECKED=1 VH_ASSUME_YES=0 VH_LOG="$T/checkup.log"
cp scripts/vh-{manager,launcher,checkup}.sh "$T/"

# Emulate trusted path metadata for the launcher's copy in the temporary directory.
find() { [[ ${*:2} == '-maxdepth 0 -perm /022 -print' ]]; }
stat() {
  if [[ $# == 4 && $1 == -c && $2 == %u && $3 == -- ]]; then echo 0; else command stat "$@"; fi
}
export -f find stat

cat >"$T/vh-common.sh" <<'SH'
source "$CHECKUP_TEST_REPO/scripts/lib/base.sh"
source "$CHECKUP_TEST_REPO/scripts/lib/fail2ban.sh"
C_R='' C_G='' C_Y='' C_B='' C_D='' C_0=''
VH_VERSION=test
ROOT_KEYS="$CHECKUP_TEST_DIR/no-keys"
SYSCTL_PARAMS=(net.ipv4.tcp_syncookies=1)
need_root() { :; }
python3() { if [[ ${1:-} == -c ]]; then command python3 "$@"; else cat >/dev/null; fi; }
fw_type() { echo none; }
fw_snapshot() { [[ ${CHECKUP_WORKER_FAIL:-0} != 1 ]] || exit 3; }
fw_label() { echo fixture; }
ss() { :; }
hostname() { :; }
docker() { :; }
docker_guard_on() { return 1; }
panel_installed() { return 1; }
ssh_login_user() { echo operator; }
access_user() { echo alternate; }
sshd_view() { printf 'port 2222\npasswordauthentication no\npubkeyauthentication yes\n'; }
sshd_eff() { sshd_view; }
ssh_status_snapshot() { :; }
sshd_eff_for() { printf 'permitrootlogin no\n'; }
sshd_get() { awk -v key="$1" '$1 == key { print $2 }' < <(sshd_view); }
ssh_x11_value() {
  [[ $1 == operator ]] || return 1
  if [[ -f $CHECKUP_TEST_DIR/x11-off.done ]]; then echo no; else echo yes; fi
}
tfa_enabled() { return 0; }
timedatectl() { echo yes; }
systemctl() {
  case $* in
    'is-active --quiet fail2ban') [[ -f $CHECKUP_TEST_DIR/setup.done ]] ;;
    'is-enabled --quiet unattended-upgrades') return 0 ;;
    *) return 1 ;;
  esac
}
fail2ban-client() { [[ $* == 'status sshd' ]]; }
f2b_banned() { echo 0; }
getent() { :; }
apt-config() { echo "VHM_APT_VALUE='1'"; }
sysctl() { if [[ -f $CHECKUP_TEST_DIR/sysctl.done ]]; then echo 'net.ipv4.tcp_syncookies = 1'; else echo 'net.ipv4.tcp_syncookies = 0'; fi; }
load_instance() { VW_CONTAINER=fixture; VW_DATA_DIR="$CHECKUP_TEST_DIR/data"; }
vw_env_snapshot() { :; }
vw_eff() {
  case $1 in
    signups_allowed) if [[ -f $CHECKUP_TEST_DIR/signups-off.done ]]; then echo false; else echo true; fi ;;
    domain) [[ ! -f $CHECKUP_TEST_DIR/domain-set.done ]] || echo 'https://vault.example.com' ;;
  esac
}
vw_admin_state() { if [[ -f $CHECKUP_TEST_DIR/admin-off.done ]]; then echo off; else echo argon2; fi; }
vw_domain_validate() { [[ $1 == 'https://vault.example.com' ]]; }
vw_sensitive_paths() { printf '%s\n' "$VW_DATA_DIR"; }
stat() {
  if [[ $* == "-c %a -- $CHECKUP_TEST_DIR/data" ]]; then
    if [[ -f $CHECKUP_TEST_DIR/permissions.done ]]; then echo 700; else echo 750; fi
  else
    command stat "$@"
  fi
}
vbm_installed() { return 1; }
vbm_uninstalled() { return 0; }
SH

cat >"$T/action.sh" <<'SH'
set -eu
[[ $# == 1 ]] || exit 2
source "$CHECKUP_TEST_REPO/scripts/lib/base.sh"
C_R='' C_G='' C_Y='' C_B='' C_D='' C_0=''
while :; do
  read_user_input '确认处理？输入 yes 继续，0 返回管理台：' response || exit "$(input_exit_status "$?" 1)"
  [[ $response != yes ]] || break
  log_err '确认无效，请输入 yes 或 0 返回管理台'
done
printf '%s %s %s\n' "${0##*/}" "$1" "$response" >>"$CHECKUP_TEST_DIR/calls"
touch "$CHECKUP_TEST_DIR/$1.done"
SH
for script in ssh fail2ban system vaultwarden; do
  cp "$T/action.sh" "$T/vh-$script.sh"
done

fail() { printf 'FAIL checkup-actions: %s\n' "$*" >&2; exit 1; }
run_menu() { printf '%s\n' 02 "$@" 0 00 | bash "$T/vh-manager.sh" 2>&1; }

# Empty, misspelled, and negative answers remain at the post-report question;
# only explicit 0 leaves it without dispatching work.
screen=$(run_menu '' typo no 0) || fail '体检报告无法返回主菜单'
[[ $screen == *'体检完成'* && $screen != *'可处理项目：'* && ! -e $T/calls ]] || fail '按 0 前不应分发处理命令'
[[ $(grep -Fc '输入无效' <<<"$screen") == 3 ]] || fail '体检后的空输入或错误输入没有留在原步骤'
screen=$(run_menu y 0) || fail '按项处理菜单无法返回主菜单'
[[ $screen == *'可处理项目：'* && ! -e $T/calls ]] || fail '输入 0 时不应分发处理命令'
screen=$(run_menu y 1 0) || fail '处理向导中的 0 无法返回主菜单'
[[ $(grep -Fc '可处理项目：' <<<"$screen") == 1 && ! -e $T/calls ]] || fail '处理向导中的 0 被吞掉，仍返回体检子菜单'
screen=$(printf '02\ny\n1\n' | bash "$T/vh-manager.sh" 2>&1) || fail '处理向导 EOF 没有正常结束'
[[ ! -e $T/calls && $screen != *'退出码 91'* ]] || fail 'EOF 被当成修改确认或普通错误'

# Supply valid interactive answers to the actual launcher. With pending
# findings it must still print just the report and leave the action stubs idle.
screen=$(printf 'y\n1\nyes\n' | bash "$T/vh-launcher.sh" checkup 2>&1) || fail "只读入口失败：$screen"
[[ $screen == *'体检完成'* && $screen != *'可处理项目：'* && ! -e $T/calls ]] || fail 'vhm checkup 进入了修改流程'
status=0
screen=$(CHECKUP_WORKER_FAIL=1 VHM_CHECKUP_SERIAL=0 bash "$T/vh-checkup.sh" interactive <<<y 2>&1) || status=$?
[[ $status != 0 && $screen == *'体检阶段异常退出'* && $screen != *'可处理项目：'* && ! -e $T/calls ]] || fail '不完整的体检仍打开了修改菜单'

# Retry a negative answer within the first action, then fix all findings. The
# original index 7 becomes invalid after X11 is fixed; the remaining items move up.
screen=$(run_menu typo y wrong 1 no yes 7 1 yes 1 yes 1 yes 1 yes 1 yes 1 yes) || fail "逐项处理流程失败：$screen"
[[ $(grep -Fc '输入无效' <<<"$screen") == 3 ]] || fail '拼写错误或刷新后失效的编号没有重问'
[[ $(grep -Fc '[1] 关闭 X11 转发' <<<"$screen") == 1 ]] || fail '确认填错后退回了体检子菜单，或成功后未移除项目'
[[ $screen == *'已开启（operator）'* && $screen == *'[1] 配置并启动 Fail2Ban'* ]] || fail '未按 SSH 登录用户检查 X11，或修复后未重新编号'
[[ $screen == *'没有其他可在此菜单处理的项目'* ]] || fail '处理完毕未退出'
cat >"$T/expected" <<'EOF'
vh-ssh.sh x11-off yes
vh-fail2ban.sh setup yes
vh-system.sh sysctl yes
vh-vaultwarden.sh signups-off yes
vh-vaultwarden.sh admin-off yes
vh-vaultwarden.sh domain-set yes
vh-vaultwarden.sh permissions yes
EOF
diff -u "$T/expected" "$T/calls" || fail '处理项分发命令或顺序出错'

screen=$(run_menu) || fail '无待处理项目时体检未退出'
[[ $screen == *'体检完成'* && $screen != *'可处理项目：'* && $screen != *'输入无效'* ]] || fail '无待处理项目时应直接返回主菜单'
echo 'PASS checkup-actions'
