#!/usr/bin/env bash
set -Eeuo pipefail
source_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=${1:?Expected a new /var/lib/vhm-port-* directory}
[[ ${VHM_SSH_PORT_INTEGRATION:-0} == 1 && $EUID == 0 && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || exit 1
[[ $work == /var/lib/vhm-port-* && ! -e $work ]] || exit 1
export VHM_TEST_MODE=0
source "$source_root/scripts/lib/trust.sh"
vh_path_trusted "$work" target || exit 1
mount --make-rprivate /
install -d -m 700 "$work"
socket_fixture=${VHM_SOCKET_FIXTURE:-0}
fixture_unit="vhm-port-${work##*/}"
export PORT_FIXTURE_CLIENT="vhm-client-${work##*/}"
if [[ $socket_fixture == 0 ]]; then mount -t tmpfs tmpfs /run; fi
cleanup() {
  if [[ $socket_fixture == 1 ]]; then
    systemctl stop "$fixture_unit.socket" "$fixture_unit.service" 2>/dev/null || true
    unlink "/etc/systemd/system/$fixture_unit.socket" 2>/dev/null || true
    unlink "/etc/systemd/system/$fixture_unit.service" 2>/dev/null || true
    unlink "/etc/systemd/system/$fixture_unit.socket.d/00-vhm.conf" 2>/dev/null || true
    rmdir "/etc/systemd/system/$fixture_unit.socket.d" 2>/dev/null || true
    systemctl daemon-reload
  fi
  if [[ -f $work/sshd.pid ]]; then kill "$(cat "$work/sshd.pid")" 2>/dev/null || true; fi
  if [[ -f $work/fail2ban.pid ]]; then kill "$(cat "$work/fail2ban.pid")" 2>/dev/null || true; fi
  ip netns delete "$PORT_FIXTURE_CLIENT" 2>/dev/null || true
}
trap cleanup EXIT
install -d -m 755 /run/sshd /run/netns
ip link set lo up
ip netns add "$PORT_FIXTURE_CLIENT"
ip link add server type veth peer name client
ip link set client netns "$PORT_FIXTURE_CLIENT"
ip address add 192.0.2.1/30 dev server
ip link set server up
ip netns exec "$PORT_FIXTURE_CLIENT" ip address add 192.0.2.2/30 dev client
ip netns exec "$PORT_FIXTURE_CLIENT" ip link set lo up
ip netns exec "$PORT_FIXTURE_CLIENT" ip link set client up
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
ssh-keygen -q -t ed25519 -N '' -f "$work/hostkey"
export VH_STATE="$work/state" VH_CHANGES="$work/state/changes" VH_CONF="$work/config" VH_LOG="$work/manager.log" VH_LOCK="$work/lock"
export SSHD_CONFIG="$work/sshd_config" SSHD_DROPIN="$work/dropins/00-vhm.conf" SSHD_BIN="$work/sshd-wrapper"
export F2B_JAIL="$work/fail2ban/jail.d/vhm-sshd.local"
export SSH_SOCKET_DROPIN="$work/socket/00-vhm.conf"
if [[ $socket_fixture == 1 ]]; then
  export SSH_SOCKET_DROPIN="/etc/systemd/system/$fixture_unit.socket.d/00-vhm.conf"
  export PORT_FIXTURE_BACKENDS='1panel-iptables,none'
fi
install -d -m 755 "$work/dropins" "$work/panel" "$work/fail2ban/jail.d"
printf 'PANEL_FIREWALL_DIR=%s/panel\n' "$work" >"$VH_CONF"
printf '#!/bin/bash\nexec /usr/sbin/sshd -f %q "$@"\n' "$SSHD_CONFIG" >"$SSHD_BIN"
chmod 700 "$SSHD_BIN"
cat >"$SSHD_CONFIG" <<EOF
Include $work/dropins/*.conf
Port 2222
ListenAddress 192.0.2.1
HostKey $work/hostkey
PidFile $work/sshd.pid
AuthorizedKeysFile $work/key.pub
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
LogLevel VERBOSE
EOF
cp -a /etc/fail2ban/. "$work/fail2ban/"
cat >"$F2B_JAIL" <<EOF
[sshd]
enabled = true
port = 2222
backend = polling
logpath = $work/sshd.log
banaction = iptables-multiport
maxretry = 100
EOF
touch "$work/sshd.log"
cat >"$work/fixture.sh" <<EOF
#!/bin/bash
set -Euo pipefail
source '$source_root/scripts/vh-ssh.sh'
guard_start() { : >"\$CHG_DIR/guard"; }
guard_stop() { :; }
socket_needs_port_sync() { return 1; }
ssh_reload() {
  sshd_test >/dev/null || return 1
  if [[ -f '$work/sshd.pid' ]]; then
    kill "\$(cat '$work/sshd.pid')" || return 1
    for attempt in {1..50}; do
      [[ -e '$work/sshd.pid' ]] || break
      sleep 0.1
    done
  fi
  /usr/sbin/sshd -f '$SSHD_CONFIG' -E '$work/sshd.log'
}
f2b_reload() { fail2ban-client -c '$work/fail2ban' -s '$work/fail2ban.sock' reload --restart sshd; }
case \$1 in
  change) with_lock change_port ;;
  rollback) with_lock change_rollback "\$2" ;;
esac
EOF
chmod 700 "$work/fixture.sh"
if [[ $socket_fixture == 1 ]]; then
  cat >"$work/socket-overrides.sh" <<EOF
ssh_service() { printf '%s\n' '$fixture_unit.service'; }
ssh_socket_used() { return 0; }
socket_needs_port_sync() { return 0; }
vh_systemctl() {
  local argument
  local -a mapped=()
  for argument in "\$@"; do
    if [[ \$argument == ssh.socket ]]; then argument='$fixture_unit.socket'; fi
    mapped+=("\$argument")
  done
  systemctl "\${mapped[@]}"
}
$(sed -n '/^ssh_reload() {/,/^}/p' "$source_root/scripts/lib/ssh.sh")
EOF
  sed -i '/^case \$1 in/i source '"$work/socket-overrides.sh" "$work/fixture.sh"
  cat >"/etc/systemd/system/$fixture_unit.socket" <<EOF
[Unit]
Description=Disposable VHM socket test
StartLimitIntervalSec=0
[Socket]
ListenStream=192.0.2.1:2222
Service=$fixture_unit.service
NetworkNamespacePath=/proc/$$/ns/net
EOF
  cat >"/etc/systemd/system/$fixture_unit.service" <<EOF
[Unit]
Description=Disposable VHM socket sshd test
StartLimitIntervalSec=0
Requires=$fixture_unit.socket
[Service]
ExecStart=/usr/sbin/sshd -D -f $SSHD_CONFIG -E $work/sshd.log
NetworkNamespacePath=/proc/$$/ns/net
EOF
  systemctl daemon-reload
fi
sshd -t -f "$SSHD_CONFIG"
if [[ $socket_fixture == 1 ]]; then
  systemctl start "$fixture_unit.socket"
else
  /usr/sbin/sshd -f "$SSHD_CONFIG" -E "$work/sshd.log"
fi
fail2ban-server -c "$work/fail2ban" -s "$work/fail2ban.sock" -p "$work/fail2ban.pid" -x -b
for ((attempt=0; attempt<100; attempt++)); do
  if fail2ban-client -s "$work/fail2ban.sock" status sshd >/dev/null 2>&1; then break; fi
  sleep 0.1
done
cp -a /etc/ufw "$work/ufw"
mount --bind "$work/ufw" /etc/ufw
python3 "$source_root/tests/integration/ssh-port.py" "$work"
