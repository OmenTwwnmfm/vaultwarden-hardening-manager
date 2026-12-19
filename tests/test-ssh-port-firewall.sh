#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
fixture_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture_dir"' EXIT
export VH_LOG=/dev/null VH_STATE="$fixture_dir/state" VH_CHANGES="$fixture_dir/state/changes"
source scripts/vh-firewall.sh
fail() { echo "FAIL $*" >&2; exit 1; }
record="$VH_CHANGES/20261218-120000-1"
trace="$fixture_dir/trace"
fw_type() { printf '%s\n' "$fixture_backend"; }
have_family() { return 0; }
ipt_add() {
  grep -Fq $'delete-id\t'"$1"$'\t'"$7" "$record/firewall-undo" || fail 'iptables wrote before durable undo'
  printf 'fixture-rule-%s\n' "$1" >"$fixture_dir/$1"
  printf 'add %s\n' "$1" >>"$trace"
  [[ ${partial_failure:-} != "$1" ]]
}
ipt_find_id() { [[ ! -f $fixture_dir/$1 ]] || cat "$fixture_dir/$1"; }
ipt_apply_line() { rm -f -- "$fixture_dir/$1"; }
persist_chain() { printf 'persist %s\n' "$1" >>"$trace"; }
ufw_add() {
  grep -Fq $'ufw-delete\t'"$6" "$record/firewall-undo" || fail 'UFW wrote before durable undo'
  printf '%s\n' "$6" >"$fixture_dir/ufw"
  [[ ${partial_failure:-} != ufw ]]
}
ufw_del_comment() { rm -f -- "$fixture_dir/ufw"; }
reset_fixture() {
  mkdir -p "$record"
  rm -f -- "$record/firewall-undo" "$fixture_dir/ipv4" "$fixture_dir/ipv6" "$fixture_dir/ufw"
  printf 'pending\n' >"$record/status"
  : >"$trace"
  partial_failure=''
}
for fixture_backend in 1panel-iptables ufw; do
  reset_fixture
  ssh_open_port "$record" 2202 "$fixture_backend" || fail "$fixture_backend open"
  [[ -s $record/firewall-undo ]] || fail "$fixture_backend no undo"
  restore "$record" || fail "$fixture_backend restore"
  restore "$record" || fail "$fixture_backend repeated restore"
  [[ ! -e $fixture_dir/ipv4 && ! -e $fixture_dir/ipv6 && ! -e $fixture_dir/ufw ]] || fail "$fixture_backend rules not restored"
done
for partial_failure in ipv6 ufw; do
  selected_failure=$partial_failure
  reset_fixture
  partial_failure=$selected_failure
  if [[ $partial_failure == ufw ]]; then fixture_backend=ufw; else fixture_backend=1panel-iptables; fi
  ssh_open_port "$record" 2202 "$fixture_backend" && fail "$partial_failure partial write accepted"
  restore "$record" || fail "$partial_failure partial rollback"
  [[ ! -e $fixture_dir/ipv4 && ! -e $fixture_dir/ipv6 && ! -e $fixture_dir/ufw ]] || fail "$partial_failure partial state remained"
done
reset_fixture
fixture_backend=ufw
ssh_open_port "$record" 2202 1panel-iptables >/dev/null 2>&1 && fail 'backend drift accepted'
[[ ! -e $record/firewall-undo ]] || fail 'backend drift reached undo or write'
printf 'confirmed\n' >"$record/status"
ssh_open_port "$record" 2202 ufw && fail 'closed transaction modified'
[[ ! -e $record/firewall-undo ]] || fail 'closed transaction reached write'
echo 'PASS ssh-port-firewall'
