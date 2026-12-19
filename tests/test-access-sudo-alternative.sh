#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
fixture_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture_dir"' EXIT
export VH_LOG=/dev/null VH_STATE="$fixture_dir/state" VH_CHANGES="$fixture_dir/state/changes"
export VH_ASSUME_YES=1
source scripts/lib/base.sh
source scripts/lib/access-sudo-alternative.sh
fail() { echo "FAIL $*" >&2; exit 1; }
log_err() { printf '%s\n' "$*" >&2; }
log_warn() { printf '%s\n' "$*" >&2; }
log_ok() { printf '%s\n' "$*"; }
fixture_classic=/usr/bin/sudo.ws
fixture_previous=/usr/lib/cargo/bin/sudo
sudo() {
  [[ $* == -V ]] || return 1
  if [[ $(cat "$fixture_dir/value") == "$fixture_classic" || ${package_classic:-0} == 1 ]]; then
    [[ ${bad_version:-0} == 0 ]] || { printf 'sudo-rs 0.2.13\n'; return; }
    printf 'Sudo version 1.9.17p2\n'
  else
    printf 'sudo-rs 0.2.13\n'
  fi
}
_access_sudo_classic_available() { [[ -e $fixture_dir/classic ]]; }
update-alternatives() {
  printf '%s\n' "$*" >>"$fixture_dir/calls"
  case $1 in
    --query)
      [[ ${query_failure:-0} == 0 ]] || return 1
      printf 'Name: sudo\nValue: %s\nAlternative: %s\n' "$(cat "$fixture_dir/value")" "$fixture_previous"
      [[ ! -e $fixture_dir/classic ]] || printf 'Alternative: %s\n' "$fixture_classic"
      case ${query_shape:-normal} in
        duplicate) printf 'Value: %s\n' "$fixture_previous" ;;
        malformed) printf 'Alternative: relative-path\n' ;;
        repeated) printf 'Alternative: %s\n' "$fixture_previous" ;;
      esac
      ;;
    --set)
      [[ $2 == sudo && ( $3 == "$fixture_classic" || $3 == "$fixture_previous" ) ]] || return 1
      if [[ $3 == "$fixture_classic" ]]; then
        [[ ${set_failure:-0} == 0 ]] || return 1
      else
        [[ ${restore_failure:-0} == 0 ]] || return 1
      fi
      printf '%s\n' "$3" >"$fixture_dir/value"
      ;;
    *) return 1 ;;
  esac
}
apt_install() {
  [[ $* == sudo ]] || fail 'incorrect official package name'
  printf 'apt sudo\n' >>"$fixture_dir/calls"
  [[ ${package_failure:-0} == 0 ]] || return 1
  : >"$fixture_dir/classic"
}
change_begin() {
  CHG_ID=20261218-120000-1 CHG_DIR="$VH_CHANGES/20261218-120000-1"
  mkdir -p "$CHG_DIR"
  change_status pending
}
change_status() { printf '%s\n' "$1" >"$CHG_DIR/status"; }
change_rollback() {
  if access_sudo_alternative_restore "$CHG_DIR"; then change_status rolled_back; else change_status rollback_failed; return 1; fi
}
reset_fixture() {
  rm -rf -- "$VH_STATE"
  mkdir -p "$VH_CHANGES"
  printf '%s\n' "$fixture_previous" >"$fixture_dir/value"
  : >"$fixture_dir/classic"
  : >"$fixture_dir/calls"
  unset query_failure query_shape set_failure restore_failure package_failure package_classic bad_version
}
ensure_classic() { access_sudo_ensure_classic >"$fixture_dir/output" 2>&1; }
for answer in no ''; do
  reset_fixture
  ensure_classic <<<"$answer" && fail 'refusal switched sudo'
  [[ $(cat "$fixture_dir/value") == "$fixture_previous" && ! -e $VH_CHANGES/20261218-120000-1 ]] || fail 'refusal mutated selection or records'
done
reset_fixture
ensure_classic </dev/null && fail 'assume-yes bypassed EOF'
reset_fixture
ensure_classic <<<yes || fail 'confirmed switch failed'
record="$VH_CHANGES/20261218-120000-1"
[[ $(cat "$fixture_dir/value") == "$fixture_classic" && $(cat "$record/status") == applied && $(cat "$record/sudo-alternative.prev") == "$fixture_previous" ]] || fail 'switch did not record selection'
access_sudo_alternative_restore "$record" || fail 'restore failed'
[[ $(cat "$fixture_dir/value") == "$fixture_previous" ]] || fail 'restore selected wrong implementation'
reset_fixture
printf '%s\n' "$fixture_classic" >"$fixture_dir/value"
ensure_classic </dev/null || fail 'classic sudo should pass without confirmation'
[[ ! -s $fixture_dir/calls ]] || fail 'classic sudo called alternatives'
for scenario in query malformed duplicate repeated unregistered inconsistent pending set version restore; do
  reset_fixture
  case $scenario in
    query) query_failure=1 ;;
    malformed|duplicate|repeated) query_shape=$scenario ;;
    unregistered) printf '/usr/bin/unknown\n' >"$fixture_dir/value" ;;
    inconsistent) printf '%s\n' "$fixture_classic" >"$fixture_dir/value"; bad_version=1 ;;
    pending) mkdir "$VH_CHANGES/existing"; printf 'pending\n' >"$VH_CHANGES/existing/status" ;;
    set) set_failure=1 ;;
    version) bad_version=1 ;;
    restore) bad_version=1 restore_failure=1 ;;
  esac
  ensure_classic <<<yes && fail "$scenario was accepted"
  if [[ $scenario == restore ]]; then
    [[ $(cat "$record/status") == rollback_failed ]] || fail 'restore failure was hidden'
  elif [[ $scenario == set || $scenario == version ]]; then
    [[ $(cat "$fixture_dir/value") == "$fixture_previous" && $(cat "$record/status") == rolled_back ]] || fail 'failed switch not restored'
  else
    ! grep -q -- '--set' "$fixture_dir/calls" || fail "$scenario reached mutation"
  fi
done
reset_fixture
rm -f "$fixture_dir/classic"
ensure_classic <<<no && fail 'package refusal accepted'
! grep -q '^apt ' "$fixture_dir/calls" || fail 'package installed before confirmation'
reset_fixture
rm -f "$fixture_dir/classic"
package_failure=1
ensure_classic <<<yes && fail 'package failure accepted'
! grep -q -- '--set' "$fixture_dir/calls" || fail 'package failure switched alternatives'
reset_fixture
rm -f "$fixture_dir/classic"
ensure_classic <<<'yes
yes' || fail 'package installation followed by switch failed'
grep -Fxq 'apt sudo' "$fixture_dir/calls" || fail 'official sudo package was not requested'
reset_fixture
command() {
  [[ $* != '-v update-alternatives' ]] || return 1
  builtin command "$@"
}
ensure_classic <<<yes && fail 'missing alternatives accepted'
[[ ! -s $fixture_dir/calls ]] || fail 'missing alternatives attempted modification'
echo 'PASS access-sudo-alternative'
