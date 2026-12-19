#!/usr/bin/env bash
# SSH / 1Panel menu typos stay at the active input until a valid choice arrives.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
chmod 700 "$T"
export VH_STATE="$T/state" VH_LOG=/dev/null
# shellcheck source=scripts/vh-ssh.sh
source scripts/vh-ssh.sh
unset SSH_CONNECTION

fail() { echo "FAIL $*" >&2; exit 1; }

# SSH key index: invalid input retries, then a valid selection reaches the
# explicit destructive-operation confirmation for that key.
ROOT_KEYS="$T/authorized_keys"
load_keys() { KEY_FP=(SHA256:first SHA256:second); KEY_DESC=(first second); KEY_LINE=(1 2); }
session_fp() { :; }
ssh_login_user() { return 1; }
confirm_yes() { printf '%s\n' "$1" >"$T/key-confirm"; return 1; }
del_key <<'EOF' >/dev/null 2>&1 || true
bad
2
EOF
grep -Fq 'SHA256:second' "$T/key-confirm" || fail 'SSH key selection did not retry or selected wrong key'

# SSH port: both malformed and occupied ports retry; a free valid port reaches
# the confirmation step without starting any migration.
effective_ports() { printf '22\n'; }
sshd_eff_err() { echo test; }
ss() { [[ $* == *':2222'* ]] && echo busy; return 0; }
wait_port_allowed() { printf '%s\n' "$1" >"$T/ssh-port"; return 0; }
fw_type() { printf 'firewalld\n'; }
socket_needs_port_sync() { return 1; }
confirm_yes() { printf '%s\n' "$1" >"$T/ssh-confirm"; return 1; }
change_port <<'EOF' >/dev/null 2>&1 || true
abc
1023
2222
2200
EOF
[[ $(<"$T/ssh-port") == 2200 ]] || fail 'SSH port input did not retry invalid/occupied values'
grep -Fq '2200' "$T/ssh-confirm" || fail 'SSH port confirmation used the wrong port'

# Source panel command functions after SSH fixtures; its functions get their
# own dependencies mocked so no service or panel configuration is touched.
# shellcheck source=scripts/vh-panel.sh
source scripts/vh-panel.sh
need_panel() { :; }
panel_url() { echo https://127.0.0.1:10086; }
panel_port_of() { echo 10086; }
ss() { return 0; }
wait_port_allowed() { printf '%s\n' "$1" >"$T/panel-port"; return 0; }
confirm_yes() { printf '%s\n' "$1" >"$T/panel-confirm"; return 1; }
change_port <<'EOF' >/dev/null 2>&1 || true
nope
80
10087
EOF
[[ $(<"$T/panel-port") == 10087 ]] || fail '1Panel port input did not retry invalid values'
grep -Fq '10087' "$T/panel-confirm" || fail '1Panel port confirmation used the wrong port'

panel_listen_mode() { echo ipv4; }
change_listen <<'EOF' >/dev/null 2>&1 || true
x
2
EOF
grep -Fq 'ipv6' "$T/panel-confirm" || fail '1Panel listen choice did not retry or select IPv6'

panel_units() { printf '1panel.service\n'; }
service_menu <<'EOF' >/dev/null 2>&1 || true
x
2
EOF
grep -Fq 'stop 1Panel' "$T/panel-confirm" || fail '1Panel service choice did not retry or select stop'

reset_available() { echo 'entrance ips'; }
timeout() { printf '%s\n' "$*" >"$T/reset-run"; }
reset_menu <<'EOF' >/dev/null 2>&1 || true
x
2
bad
EOF
[[ ! -e $T/reset-run ]] || fail '1Panel reset ran without the exact confirmation'
reset_menu <<'EOF' >/dev/null 2>&1 || true
x
2
ips
EOF
[[ $(<"$T/reset-run") == '60 1pctl reset ips' ]] || fail '1Panel reset choice did not retry before confirmation'

echo 'PASS input-retry-menus'
