#!/usr/bin/env bash
# Exercise real menu dispatch with all host-dependent commands replaced by fixtures.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export NAV_FIXTURE="$T" VH_ASSUME_YES=0 VH_LOG=/dev/null
unset VHM_AUTO_UPDATE_CHECKED VH_MENU_MODE NAV_STARTUP
mkdir -p "$T/scripts/lib"
cp scripts/vh-{manager,ssh,panel}.sh "$T/scripts/"
cp scripts/lib/base.sh "$T/scripts/lib/"
cat >"$T/scripts/vh-common.sh" <<'EOF'
VH_CONF=$NAV_FIXTURE/hardening.conf
VH_STATE=$NAV_FIXTURE/state
VH_CHANGES=$VH_STATE/changes
VH_VERSION=$(<"$NAV_FIXTURE/VERSION")
VH_EXIT_LOCKED=75 VH_SOURCE_AVAILABLE=11 VH_SOURCE_UPDATED=10
C_R='' C_G='' C_Y='' C_B='' C_D='' C_0=''
source "$VH_DIR/lib/base.sh"
need_root() { :; }
with_lock() { "$@"; }
ssh_login_user() { echo fixture; }
sshd_get() { [[ $1 == port ]] && echo 22; }
tfa_enabled() { return 1; }
tfa_pam_nullok() { return 1; }
systemctl() { return 1; }
panel_installed() { return 0; }
panel_url() { :; }
panel_port_of() { :; }
panel_active() { return 1; }
panel_units() { echo checked >>"$NAV_FIXTURE/panel-units"; }
panel_version() { echo fixture; }
fw_label() { echo fixture; }
load_instance() { return 1; }
detect_instance() { return 1; }
vh_legacy_cleanup() { :; }
vbm_installed() { return 1; }
vbm_uninstalled() { return 0; }
journalctl() { echo checked >>"$NAV_FIXTURE/journal"; }
update_mode() { echo "${NAV_STARTUP:-off}"; }
source_check() {
  printf 'checked %s\n' "$*" >>"$NAV_FIXTURE/checks"
  UPD_BEFORE=v0.0.1 UPD_TARGET=v0.0.2
  return "$VH_SOURCE_AVAILABLE"
}
source_commit_label() { echo "$1"; }
source_show_pending() { echo fixture-change; }
source_verify() { :; }
source_apply() {
  echo applied >>"$NAV_FIXTURE/applied"
  echo 0.0.2 >"$NAV_FIXTURE/VERSION"
  return "$VH_SOURCE_UPDATED"
}
sleep() { :; }
EOF
cat >"$T/scripts/vh-launcher.sh" <<'EOF'
case $1 in
  deps) : ;;
  menu)
    echo "$VHM_AUTO_UPDATE_CHECKED" >>"$NAV_FIXTURE/restarts"
    exec bash "$NAV_FIXTURE/scripts/vh-manager.sh"
    ;;
  *) exit 1 ;;
esac
EOF
echo 0.0.1 >"$T/VERSION"
touch "$T/hardening.conf"

fail() { cat "$T/output" >&2; printf 'FAIL %s\n' "$*" >&2; exit 1; }
console() {
  timeout 15 bash "$T/scripts/vh-manager.sh" >"$T/output" 2>&1 || fail "manager exited with $?: $1"
}
dashboard_count() {
  [[ $(grep -c 'Vaultwarden Hardening Manager' "$T/output") == "$1" ]] || fail "expected $1 dashboard renderings"
}

console 'cancel first setup' <<<'1
mistyped
0
00'
dashboard_count 2
[[ ! -d $T/state ]] || fail 'cancelled first setup changed state'
console 'finish first setup' <<<'1
yes
mistyped
0
00'
dashboard_count 2
[[ -d $T/state/changes ]] || fail 'confirmed first setup did not run'

console 'cancel login history' <<<'9
366
0
00'
dashboard_count 2
[[ ! -e $T/journal ]] || fail 'cancelled login history queried the journal'
console 'login history EOF' <<< '9'
dashboard_count 1
[[ ! -e $T/journal ]] || fail 'login history queried the journal at EOF'

console 'panel has no systemd units' <<<'14
mistyped
0
00'
dashboard_count 2
[[ $(<"$T/panel-units") == checked ]] || fail 'panel precondition was retried without input'
grep -Fq '未找到 1Panel 的 systemd 服务' "$T/output" || fail 'missing panel units were not reported'

VH_ASSUME_YES=1 console 'cancel manual update' <<<'28
no
0
00'
dashboard_count 2
[[ ! -e $T/applied && ! -e $T/restarts ]] || fail 'manual update ran without yes'
VH_ASSUME_YES=1 NAV_STARTUP=notify console 'exit while startup check runs' <<<'00'
dashboard_count 1
[[ ! -e $T/applied && ! -e $T/restarts ]] || fail 'startup update ran without yes'
NAV_STARTUP=notify console 'startup update EOF' </dev/null
[[ ! -e $T/applied && ! -e $T/restarts ]] || fail 'startup update ran at EOF'
console 'confirm manual update and reload after 0' <<<'28
yes
0
00'
dashboard_count 2
[[ $(<"$T/applied") == applied && $(<"$T/restarts") == 1 ]] || fail 'manual update did not apply and reload exactly once'
grep -Fq 'v0.0.2 · 1Panel Edition' "$T/output" || fail 'new manager did not render the updated version'
[[ $(grep -c '^checked $' "$T/checks") == 2 ]] || fail 'manual update checks changed or repeated after restart'

echo 'PASS manager-navigation'
