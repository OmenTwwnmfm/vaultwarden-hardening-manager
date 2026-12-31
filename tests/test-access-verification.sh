#!/usr/bin/env bash
# Test phase binding, record expiry and menu locking without touching SSH or sudo.
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
fixture=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture"' EXIT
export VH_LOG=/dev/null VH_STATE="$fixture/state" VH_CONF="$fixture/config" VH_LOCK="$fixture/lock"
# shellcheck source=scripts/vh-access.sh
source scripts/vh-access.sh
fail() { echo "FAIL $*" >&2; if [[ -f $fixture/result ]]; then cat "$fixture/result" >&2; fi; exit 1; }
need_root() { :; }
access_set_user() { [[ $1 == alice ]] || return 2; ACCESS_UID=1000; }
access_create_user() { [[ ${VH_LOCK_HELD:-0} == 1 ]] || return 1; echo "$1" >"$fixture/created"; }
access_status_user() { echo "$1" >"$fixture/displayed"; }
access_safe_path() { [[ $1 == "$fixture/"* && ! -L $1 ]]; }
access_write() { cat >"$1"; }
access_ticks() { echo "$fixture_tick"; }
access_session() { [[ $1 == alice && $2 == 1000 && ${3:-} == "$expected_mode" ]] || return 2; echo "$session_id"; }
access_admin_verify() {
  [[ $1 == "$record" && $2 == alice && $3 == "$stage" ]] || return 1
  if [[ $race == expire ]]; then fixture_tick=300; fi
  if [[ $race == rollback ]]; then echo rolled_back >"$record/status"; fi
  if [[ $race == next ]]; then echo final >"$record/access-phase"; fi
}
access_root_ssh_closed() { [[ $stage == final ]]; }
access_status_summary() { :; }
access_list_users() { :; }
access_admin_wizard() { [[ ${VH_LOCK_HELD:-0} == 1 ]] || fail 'wizard missing lock'; }
fixture_tick=150 stage=login session_id=45:120 race=none expected_mode=sudo-i
SUDO_USER=alice SUDO_UID=1000 SUDO_COMMAND=/bin/bash
change=20261225-161201-27002
record="$VH_CHANGES/$change"
marker="$record/access-verified-login"
mkdir -p "$record"
printf 'ACCESS_USER=alice\nACCESS_CHANGE=%s\n' "$change" >"$ACCESS_STATE"
: >"$record/guard"
echo admin >"$record/access-kind"
echo alice >"$record/access-user"
echo 100 >"$record/access-cutoff"
echo 300 >"$record/access-expires"
echo login >"$record/access-phase"
echo pending >"$record/status"

access_verify >"$fixture/result" 2>&1 || fail 'sudo -i shortcut failed'
[[ $(cat "$marker") == "$session_id" ]] || fail 'shortcut failed to record current connection'
rm -f -- "$marker"
for race in expire rollback next; do
  access_verify >"$fixture/result" 2>&1 && fail "accepted $race during policy validation"
  [[ ! -e $marker ]] || fail "recorded $race"
  fixture_tick=150
  echo pending >"$record/status"
  echo login >"$record/access-phase"
done
race=none
SUDO_UID=1001 access_verify >/dev/null 2>&1 && fail 'wrong sudo UID accepted'
session_id=45:100 access_verify >/dev/null 2>&1 && fail 'connection at phase boundary accepted'
fixture_tick=300 access_verify >/dev/null 2>&1 && fail 'expired phase accepted'
access_verify "$change" final >/dev/null 2>&1 && fail 'wrong phase accepted'
access_verify "$change" login extra >/dev/null 2>&1 && fail 'unexpected arguments accepted'
echo su >"$record/access-kind"
access_verify >/dev/null 2>&1 && fail 'shortcut accepted a su record'
echo admin >"$record/access-kind"
echo bob >"$record/access-user"
access_verify >/dev/null 2>&1 && fail 'user mismatch accepted'
echo alice >"$record/access-user"
[[ ! -e $marker ]] || fail 'refused verification created marker'

(
  exec 8>"$VH_LOCK" && flock -n 8 || exit 1
  access_auth_menu <<<5 >"$fixture/result" 2>&1 || exit 1
  [[ $(cat "$marker") == "$session_id" ]] || exit 1
  echo confirmed >"$record/status"
  access_auth_menu <<<$'2\n2\nalice\n0' >/dev/null 2>&1 || exit 1
  [[ -f $fixture/displayed && $(cat "$fixture/displayed") == alice ]] || exit 1
  access_auth_menu <<<$'2\n2\nbob\n0' >/dev/null 2>&1 || :
  [[ ! -e $fixture/created ]] || exit 1
  access_auth_menu <<<1 >/dev/null 2>&1 && exit 1
  [[ $? == 75 ]]
) || fail 'verification must work while conflicting mutations remain locked'
access_auth_menu <<<$'2\n2\nbob\n0' >/dev/null 2>&1 || fail 'account creation unavailable after lock release'
[[ -f $fixture/created && $(cat "$fixture/created") == bob ]] || fail 'account creation did not hold the modification lock'
access_auth_menu <<<1 >/dev/null 2>&1 || fail 'wizard lock unavailable after other operation ended'
flock -n "$VH_LOCK" true || fail 'idle menu retained global lock'
access_verify >/dev/null 2>&1 && fail 'confirmed record still available'
echo pending >"$record/status"
echo final >"$record/access-phase"
echo 140 >"$record/access-cutoff"
stage=final
access_verify >/dev/null 2>&1 && fail 'login session reused for final approval'
expected_mode='' SUDO_COMMAND="/usr/local/bin/vhm access-verify $change final" session_id=55:145
access_verify "$change" final >/dev/null 2>&1 || fail 'explicit direct sudo command failed'
[[ $(cat "$record/access-verified-final") == "$session_id" ]] || fail 'final verification recorded wrong connection'

CHG_DIR="$fixture/guarded"
mkdir "$CHG_DIR"
: >"$CHG_DIR/guard"
echo pending >"$CHG_DIR/status"
deadline=$((SECONDS + 30))
access_prepare_phase login alice "$deadline" >/dev/null || fail 'could not open login phase'
expires=$(cat "$CHG_DIR/access-expires") || fail 'missing phase expiry'
fixture_tick=$((expires - 1))
access_prepare_phase final alice "$deadline" >/dev/null || fail 'could not open final phase'
[[ $(cat "$CHG_DIR/access-expires") == "$expires" ]] || fail 'final phase extended the deadline'
fixture_tick=$expires
access_prepare_phase final alice "$deadline" >/dev/null && fail 'opened phase past the shared expiry'
echo 'PASS access-verification'
