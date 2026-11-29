#!/usr/bin/env bash
# Exercise field-by-field input, stopping before any live configuration changes.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_LOG=/dev/null F2B_JAIL="$T/sshd.local" SSH_CONNECTION=''
printf '[sshd]\nmaxretry = 5\n' >"$F2B_JAIL"
fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }

# shellcheck source=scripts/vh-fail2ban.sh
source scripts/vh-fail2ban.sh
sshd_get() { echo 22; }
fail2ban-client() { return 0; }
confirm_yes() { return 1; }
setup <<'EOF' >"$T/f2b" 2>&1
0
4
tomorrow

??
-1
999.0.0.1
192.0.2.1 2001:db8::/32
EOF
if ! grep -Fq '10m 内失败 4 次封禁 -1，白名单 192.0.2.1 2001:db8::/32' "$T/f2b"; then
  cat "$T/f2b" >&2
  fail 'Fail2Ban did not retain earlier valid fields and apply the missing findtime default'
fi
grep -Fq '白名单格式无效' "$T/f2b" || fail 'Fail2Ban accepted an invalid address'

# shellcheck source=scripts/vh-firewall.sh
source scripts/vh-firewall.sh
confirm_yes() { printf '%s\n' "$1" >"$T/confirm"; return 1; }
add_rule iptables <<'EOF' >"$T/firewall" 2>&1
bogus

icmp
udp
65536
0053
invalid
192.0.2.8/24
top
1
test rule
EOF
[[ $(<"$T/confirm") == '确认添加？' ]] || fail 'firewall add did not retry invalid fields'
grep -Fq 'allow udp/53，来源 192.0.2.0/24，位置 1' "$T/firewall" || fail 'firewall add lost already accepted values'

load_iptables_rules() {
  for ((j = 0; j < 8; j++)); do
    R_ID+=(12345678901234567) R_FAMILY+=(ipv4) R_RAW+=('')
  done
}
delete_rule iptables <<'EOF' >"$T/firewall" 2>&1
9
08
EOF
[[ $(<"$T/confirm") == '确认删除第 8 条规则？' ]] || fail 'firewall delete did not retry or normalize a leading zero'

echo 'PASS network-input-retry'
