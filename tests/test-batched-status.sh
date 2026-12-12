#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null
source scripts/vh-common.sh
fail() { printf 'FAIL batched status: %s\n' "$*" >&2; exit 1; }
sysctl() {
  printf '%s\n' "$*" >>"$test_dir/sysctl"
  printf 'net.ipv4.tcp_syncookies = 1\nnet.ipv4.conf.all.rp_filter = 2\n'
  return 1
}
sysctl_snapshot
[[ $(wc -l <"$test_dir/sysctl") == 1 ]] || fail 'sysctl was not batched'
[[ ${SYSCTL_VALUES[net.ipv4.conf.all.rp_filter]} == 2 ]] || fail 'partial success was discarded'
[[ ! ${SYSCTL_VALUES[net.ipv6.conf.all.accept_redirects]+present} ]] || fail 'missing key was assigned another value'
apt-config() { [[ $* == 'shell VHM_APT_VALUE APT::Periodic::Unattended-Upgrade' ]] || fail 'APT effective setting not queried'; echo "VHM_APT_VALUE='$apt_value'"; }
apt_value=1
apt_auto_upgrades || fail 'effective enabled setting rejected'
apt_value=0
apt_auto_upgrades && fail 'effective disabled setting accepted'
apt_value='1;echo injected'
apt_auto_upgrades && fail 'invalid APT value accepted'
source scripts/vh-firewall.sh
iptables() {
  printf '%s\n' "$*" >>"$test_dir/iptables"
  printf '%s\n' '-P INPUT DROP' '-A INPUT -j 1PANEL_BASIC' '-N 1PANEL_BASIC' '-A 1PANEL_BASIC -p tcp --dport 443 -j ACCEPT'
}
ip6tables() { iptables "$@"; }
fw_menu_snapshot
[[ $(backend) == iptables ]] || fail 'cached backend changed'
have_family ipv4 && have_family ipv6 || fail 'cached families missing'
load_iptables_rules
[[ ${#R_RAW[@]} == 2 && ${R_RAW[0]} == *'--dport 443'* ]] || fail 'cached rules changed'
show_iptables_chains >/dev/null
[[ $(wc -l <"$test_dir/iptables") == 2 ]] || fail 'display queried chains repeatedly'
FWM_SNAPSHOT=0 FW_SNAPSHOT=0
have_family ipv4
[[ $(wc -l <"$test_dir/iptables") == 3 ]] || fail 'mutation reused display snapshot'
echo 'PASS batched-status'
