#!/usr/bin/env bash
# 公共入口：路径与颜色等全局变量，然后按主题加载 lib/ 中的函数库
# shellcheck disable=SC2034
vh_bootstrap_check() {
  local path=$1 metadata owner mode
  [[ -f $path && ! -L $path ]] || return 1
  while :; do
    [[ ! -L $path ]] || return 1
    metadata=$(stat -c '%u %a' -- "$path") || return 1
    read -r owner mode <<<"$metadata"
    [[ $owner == 0 || ( ${VHM_TEST_MODE:-0} == 1 && $owner == "$EUID" ) ]] || return 1
    (( (8#$mode & 8#022) == 0 )) || return 1
    [[ $path != / && ${VHM_TEST_MODE:-0} != 1 ]] || break
    path=$(dirname -- "$path")
  done
}
vh_bootstrap_check "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/$(basename "${BASH_SOURCE[0]}")" || { echo '错误：公共入口路径不安全' >&2; exit 1; }
F2B_SYNC_PATH=${F2B_SYNC_PATH:-/etc/systemd/system/vhm-ssh-port-sync.path}
F2B_SYNC_SERVICE=${F2B_SYNC_SERVICE:-/etc/systemd/system/vhm-ssh-port-sync.service}
F2B_SYNC_TIMER=${F2B_SYNC_TIMER:-/etc/systemd/system/vhm-ssh-port-sync.timer}

VH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
vh_bootstrap_check "$VH_DIR/lib/trust.sh" || { echo '错误：信任模块不安全' >&2; exit 1; }
# shellcheck source=scripts/lib/trust.sh
source "$VH_DIR/lib/trust.sh"
vh_validate_environment || exit 1
for vh_module in "$VH_DIR"/*.sh "$VH_DIR"/lib/*.sh; do
  vh_path_trusted "$vh_module" || { printf '错误：项目文件不安全：%s\n' "$vh_module" >&2; exit 1; }
done
VH_VERSION="$(cat "$VH_DIR/../VERSION" 2>/dev/null || echo unknown)"
VH_CONF=${VH_CONF:-/etc/vaultwarden-hardening.conf}
VH_STATE=${VH_STATE:-/var/lib/vaultwarden-hardening}
VH_LOG=${VH_LOG:-/var/log/vaultwarden-hardening.log}
VH_LOCK=${VH_LOCK:-/run/vaultwarden-hardening.lock}
VH_CHANGES=${VH_CHANGES:-$VH_STATE/changes}
VH_EXIT_LOCKED=75
GUARD_SECONDS=${GUARD_SECONDS:-300}

SSHD_CONFIG=${SSHD_CONFIG:-/etc/ssh/sshd_config}
SSHD_DROPIN=${SSHD_DROPIN:-/etc/ssh/sshd_config.d/00-vhm.conf}
SSH_SOCKET_DROPIN=${SSH_SOCKET_DROPIN:-/etc/systemd/system/ssh.socket.d/00-vhm.conf}
PAM_SSHD=${PAM_SSHD:-/etc/pam.d/sshd}
GA_FILE=${GA_FILE:-/root/.google_authenticator}
ROOT_KEYS=${ROOT_KEYS:-/root/.ssh/authorized_keys}
ACCESS_STATE=${ACCESS_STATE:-$VH_STATE/access.conf}
ACCESS_KEYS_DIR=${ACCESS_KEYS_DIR:-/etc/ssh/vhm-authorized-keys}
ACCESS_SECRETS_DIR=${ACCESS_SECRETS_DIR:-/etc/security/vhm-access}
PAM_ACCESS_SSH=${PAM_ACCESS_SSH:-/etc/pam.d/vhm-access-ssh}
PAM_ACCESS_LEGACY=${PAM_ACCESS_LEGACY:-/etc/pam.d/vhm-access-ssh-legacy}
F2B_JAIL=${F2B_JAIL:-/etc/fail2ban/jail.d/vhm-sshd.local}
SYSCTL_FILE=${SYSCTL_FILE:-/etc/sysctl.d/90-vhm-hardening.conf}
AUTO_UPGRADES=${AUTO_UPGRADES:-/etc/apt/apt.conf.d/20auto-upgrades}

# [02] 和 [24] 共用建议值。反向路径过滤用宽松模式，以兼容 Docker 多网卡。
SYSCTL_PARAMS=(
  net.ipv4.tcp_syncookies=1
  net.ipv4.conf.all.rp_filter=2
  net.ipv4.conf.default.rp_filter=2
  net.ipv4.conf.all.accept_redirects=0
  net.ipv4.conf.default.accept_redirects=0
  net.ipv6.conf.all.accept_redirects=0
  net.ipv6.conf.default.accept_redirects=0
  net.ipv4.conf.all.secure_redirects=0
  net.ipv4.conf.all.send_redirects=0
  net.ipv4.conf.default.send_redirects=0
  net.ipv4.conf.all.accept_source_route=0
  net.ipv4.conf.default.accept_source_route=0
  net.ipv6.conf.all.accept_source_route=0
  net.ipv4.icmp_echo_ignore_broadcasts=1
  net.ipv4.icmp_ignore_bogus_error_responses=1
)

VBM_CONF=${VBM_CONF:-/etc/vaultwarden-backup.conf}
VBM_WORKER=${VBM_WORKER:-/usr/local/sbin/vw-backup.sh}

if [[ -t 1 ]]; then
  C_R=$'\e[31m' C_G=$'\e[32m' C_Y=$'\e[33m' C_B=$'\e[36m' C_D=$'\e[2m' C_0=$'\e[0m'
else
  C_R='' C_G='' C_Y='' C_B='' C_D='' C_0=''
fi

# ---------- 函数库 ----------
# 按主题拆分在 lib/ 中；加载顺序与拆分前的定义顺序一致
vh_path_trusted "$VH_DIR/lib/base.sh" || exit 1
# shellcheck source=scripts/lib/base.sh
source "$VH_DIR/lib/base.sh"
vh_path_trusted "$VH_DIR/lib/vaultwarden.sh" || exit 1
# shellcheck source=scripts/lib/vaultwarden.sh
source "$VH_DIR/lib/vaultwarden.sh"
vh_path_trusted "$VH_DIR/lib/changes.sh" || exit 1
# shellcheck source=scripts/lib/changes.sh
source "$VH_DIR/lib/changes.sh"
vh_path_trusted "$VH_DIR/lib/ssh.sh" || exit 1
# shellcheck source=scripts/lib/ssh.sh
source "$VH_DIR/lib/ssh.sh"
vh_path_trusted "$VH_DIR/lib/access-sudo.sh" || exit 1
# shellcheck source=scripts/lib/access-sudo.sh
source "$VH_DIR/lib/access-sudo.sh"
vh_path_trusted "$VH_DIR/lib/access-profiles.sh" || exit 1
# shellcheck source=scripts/lib/access-profiles.sh
source "$VH_DIR/lib/access-profiles.sh"
vh_path_trusted "$VH_DIR/lib/firewall.sh" || exit 1
# shellcheck source=scripts/lib/firewall.sh
source "$VH_DIR/lib/firewall.sh"
vh_path_trusted "$VH_DIR/lib/panel.sh" || exit 1
# shellcheck source=scripts/lib/panel.sh
source "$VH_DIR/lib/panel.sh"
vh_path_trusted "$VH_DIR/lib/fail2ban.sh" || exit 1
# shellcheck source=scripts/lib/fail2ban.sh
source "$VH_DIR/lib/fail2ban.sh"
vh_path_trusted "$VH_DIR/lib/legacy.sh" || exit 1
# shellcheck source=scripts/lib/legacy.sh
source "$VH_DIR/lib/legacy.sh"
vh_path_trusted "$VH_DIR/lib/update.sh" || exit 1
# shellcheck source=scripts/lib/update.sh
source "$VH_DIR/lib/update.sh"
