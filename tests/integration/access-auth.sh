#!/usr/bin/env bash
set +x
set -Eeuo pipefail
export VHM_TEST_MODE=1
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if [[ ${VHM_ACCESS_INTEGRATION:-0} != 1 || ! -f /.dockerenv || $EUID != 0 ]]; then
  echo 'Run only inside a disposable Docker container with VHM_ACCESS_INTEGRATION=1' >&2
  exit 1
fi

for dependency in /usr/sbin/sshd useradd chpasswd ssh-keygen python3 visudo; do
  command -v "$dependency" >/dev/null || { echo 'Missing integration test dependency' >&2; exit 1; }
done

work=$(mktemp -d /run/vhm-access-test.XXXXXX)
sshd_pid=''
stage=fixture
cleanup() {
  local status=$1
  if [[ -n $sshd_pid ]]; then
    kill "$sshd_pid" 2>/dev/null || true
    wait "$sshd_pid" 2>/dev/null || true
  fi
  if ((status != 0)); then
    printf 'FAIL access-auth stage=%s status=%d\n' "$stage" "$status" >&2
    if [[ -s $work/rollback.log ]]; then
      cat "$work/rollback.log" >&2
    fi
    if [[ -s $work/sshd.log ]]; then
      # sshd uses VERBOSE, and all clients and accounts here belong to this fixture.
      # Only include server lifecycle, connection, and error lines in CI output.
      grep -Ei '^(sshd(-session|-auth)?: |fatal: |error: |Server listening |Connection |Accepted |Failed |Unable to negotiate |PAM: )' \
        "$work/sshd.log" | tail -n 30 >&2 || true
    fi
  fi
  rm -rf -- "$work"
}
trap 'cleanup "$?"' EXIT
export VH_STATE="$work/state" VH_CHANGES="$work/state/changes" VH_LOG=/dev/null
export VH_LOCK="$work/lock" VH_CONF="$work/hardening.conf"
export SSHD_CONFIG=/etc/ssh/sshd_config PAM_SSHD=/etc/pam.d/sshd
unset SSH_CONNECTION SSH_CLIENT SSH_TTY

useradd --create-home --shell /bin/bash --groups sudo vhmaccess
useradd --create-home --shell /bin/bash --groups sudo vhmlegacy
useradd --create-home --shell /bin/bash vhmkey
install -d -m 755 /run/sshd
install -d -m 700 "$work/project/scripts/lib"
install -m 600 VERSION "$work/project/VERSION"
install -m 600 scripts/*.sh "$work/project/scripts/"
install -m 600 scripts/lib/*.sh "$work/project/scripts/lib/"
test ! -e /usr/local/bin/vhm
cat >/usr/local/bin/vhm <<EOF
#!/bin/bash
export VHM_TEST_MODE=1
export VH_STATE='$VH_STATE' VH_CHANGES='$VH_CHANGES' VH_LOG=/dev/null
export VH_LOCK='$VH_LOCK' VH_CONF='$VH_CONF'
case \${1:-} in
  test-ssh-login)
    unset SSH_CONNECTION SSH_CLIENT SSH_TTY
    exec bash -c '
      source "\$1"
      ((EUID == 0)) || exit 2
      menu=\$(render_menu)
      grep -Eq "^│ +当前 SSH 登录用户：\$2 +│\$" <<<"\$menu"
    ' test-ssh-login '$work/project/scripts/vh-manager.sh' "\${2:-}"
    ;;
  test-create-user)
    exec bash '$work/project/scripts/vh-access.sh' auth-menu
    ;;
  test-root-switch|test-root-rollback|test-su-switch|test-sudo-grant|test-admin-wizard)
    exec bash '$work/root-switch-fixture.sh' "\$@"
    ;;
  test-password-menu|test-keys-menu|test-totp-rebind|test-totp-codes)
    exec bash '$work/root-switch-fixture.sh' "\$@"
    ;;
esac
exec bash '$work/project/scripts/vh-launcher.sh' "\$@"
EOF
chmod 755 /usr/local/bin/vhm
cat >"$work/root-switch-fixture.sh" <<'EOF'
#!/bin/bash
set -Eeuo pipefail
work=$(dirname "${BASH_SOURCE[0]}")
source "$work/project/scripts/vh-access.sh"

# Systemd and time-sync checks are substituted. The menu, deadlines, verification and rollback are real.
guard_start() { : >"$CHG_DIR/guard"; }
guard_stop() { :; }
time_synced() { return 0; }
auth_log() { cat "$work/sshd.log"; }
ssh_reload() {
  sshd_test >/dev/null || return 1
  python3 - "$work" <<'PY'
import os
from pathlib import Path
import signal
import sys
import time

work = Path(sys.argv[1])
with (work / "sshd.log").open("rb") as log:
    log.seek(0, os.SEEK_END)
    os.kill(int((work / "sshd-master.pid").read_text()), signal.SIGHUP)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if b"Server listening on 127.0.0.1 port 2222" in log.readline():
            sys.exit(0)
        time.sleep(0.05)
sys.exit("FAIL access-auth: SSH listener did not reload")
PY
}

need_root
case $1 in
  test-root-switch)
    GUARD_SECONDS=$2
    with_lock access_disable_root_menu "$3"
    ;;
  test-su-switch)
    GUARD_SECONDS=$2
    with_lock access_su_setup vhmkey "$3"
    ;;
  test-sudo-grant) with_lock access_grant_sudo "$2" ;;
  test-admin-wizard)
    GUARD_SECONDS=$2
    with_lock access_admin_wizard
    ;;
  test-password-menu) with_lock access_password_menu ;;
  test-keys-menu) with_lock access_keys_menu ;;
  test-totp-rebind)
    GUARD_SECONDS=120
    case $2 in
      ssh) with_lock access_totp_rebind vhmaccess "$ACCESS_SECRETS_DIR/vhmaccess/totp" ssh ;;
      sudo) with_lock access_totp_rebind vhmaccess "$ACCESS_SECRETS_DIR/root/sudo-totp" sudo ;;
      legacy) with_lock access_totp_rebind root "$GA_FILE" legacy ;;
      *) exit 1 ;;
    esac
    ;;
  test-totp-codes) with_lock access_totp_object root "$GA_FILE" legacy ;;
  test-root-rollback) with_lock change_rollback "$2" >"$work/rollback.log" 2>&1 ;;
esac
EOF
ssh-keygen -q -t ed25519 -N '' -f "$work/hostkey"
cat >"$SSHD_CONFIG" <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $work/hostkey
PidFile $work/sshd.pid
UsePAM yes
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
AuthenticationMethods any
AuthorizedKeysFile .ssh/authorized_keys
StrictModes yes
PermitEmptyPasswords no
UseDNS no
PrintMotd no
LogLevel VERBOSE
EOF
if /usr/sbin/sshd -T -o PerSourcePenalties=no >/dev/null 2>&1; then
  printf 'PerSourcePenalties no\n' >>"$SSHD_CONFIG"
fi

# This file is intentionally outside the main config's Includes.
inert_dropin=/etc/ssh/sshd_config.d/77-vhm-unreferenced.conf
install -d -m 755 "${inert_dropin%/*}"
printf 'Port 23222\nAllowUsers vhmkey\n' >"$work/inert-dropin.conf"
install -m 644 "$work/inert-dropin.conf" "$inert_dropin"

# shellcheck source=scripts/vh-access.sh
source "$work/project/scripts/vh-access.sh"
access_set_user vhmaccess
install -d -m 755 "$(dirname "$ACCESS_KEY_FILE")"
install -d -m 700 "$(dirname "$ACCESS_GA_FILE")"
python3 tests/integration/access-auth.py fixture "$work" --key-file "$ACCESS_KEY_FILE" --seed-file "$ACCESS_GA_FILE"

start_sshd() {
  /usr/sbin/sshd -t -f "$SSHD_CONFIG"
  /usr/sbin/sshd -D -e -f "$SSHD_CONFIG" 2>"$work/sshd.log" &
  sshd_pid=$!
  printf '%s\n' "$sshd_pid" >"$work/sshd-master.pid"
  python3 - <<'PY'
import socket
import time

deadline = time.monotonic() + 10
state = "no connection attempt"
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 2222), timeout=1) as client:
            with client.makefile("rb") as reader:
                if reader.readline(256).startswith(b"SSH-2.0-"):
                    break
        state = "connection closed before the SSH banner"
    except OSError as error:
        state = type(error).__name__
    time.sleep(0.1)
else:
    raise SystemExit("FAIL access-auth: SSH server did not send a banner (" + state + ")")
PY
}

restart_sshd() {
  kill "$sshd_pid"
  wait "$sshd_pid" || true
  sshd_pid=''
  start_sshd
}

expect_inert_dropin() {
  if ! cmp -s "$work/inert-dropin.conf" "$inert_dropin"; then
    echo 'FAIL access-auth: unrelated SSH drop-in changed' >&2
    return 1
  fi
  access_expect_for vhmlegacy 127.0.0.1 port 2222 &&
    access_expect_for vhmlegacy 127.0.0.1 allowusers ''
}

stage='sudo-alternative'
sudo_version=$(LC_ALL=C sudo -V)
if grep -Eq '^sudo-rs([[:space:]]|$)' <<<"$sudo_version"; then
  _access_sudo_alternative_query
  original_sudo=$SUDO_ALT_VALUE
  [[ $SUDO_ALT_CLASSIC == yes ]]
  pam_before=$(sha256sum /etc/pam.d/sudo /etc/sudoers)
  if VH_ASSUME_YES=1 access_sudo_ensure_classic <<<no >"$work/alternative-decline.log" 2>&1; then exit 1; fi
  if VH_ASSUME_YES=1 access_sudo_ensure_classic </dev/null >"$work/alternative-eof.log" 2>&1; then exit 1; fi
  _access_sudo_alternative_query
  [[ $SUDO_ALT_VALUE == "$original_sudo" && $(sha256sum /etc/pam.d/sudo /etc/sudoers) == "$pam_before" ]]
  [[ ! -d $VH_CHANGES ]] || [[ -z $(find "$VH_CHANGES" -mindepth 1 -maxdepth 1 -type d -print -quit) ]]
  access_sudo_ensure_classic <<<yes
  _access_sudo_alternative_query
  [[ $SUDO_ALT_VALUE == /usr/bin/sudo.ws && $(sha256sum /etc/pam.d/sudo /etc/sudoers) == "$pam_before" ]]
  alternative_record=''
  for candidate in "$VH_CHANGES"/*; do
    if [[ -f $candidate/sudo-alternative.prev ]]; then
      [[ -z $alternative_record ]]
      alternative_record=${candidate##*/}
    fi
  done
  [[ -n $alternative_record && $(cat "$VH_CHANGES/$alternative_record/status") == applied ]]
  access_grant_sudo vhmkey <<<yes
  [[ -f $SUDOERS_DIR/90-vhm-admin-vhmkey ]]
  grant_record=''
  for candidate in "$VH_CHANGES"/*; do
    if [[ ${candidate##*/} != "$alternative_record" && $(cat "$candidate/status") == applied ]]; then
      [[ -z $grant_record ]]
      grant_record=${candidate##*/}
    fi
  done
  [[ -n $grant_record ]]
  if change_rollback "$alternative_record" >"$work/alternative-dependency.log" 2>&1; then exit 1; fi
  _access_sudo_alternative_query
  [[ $SUDO_ALT_VALUE == /usr/bin/sudo.ws ]]
  change_rollback "$grant_record"
  [[ ! -e $SUDOERS_DIR/90-vhm-admin-vhmkey ]]
  change_rollback "$alternative_record"
  _access_sudo_alternative_query
  [[ $SUDO_ALT_VALUE == "$original_sudo" && $(cat "$VH_CHANGES/$alternative_record/status") == rolled_back ]]
  sudo_version=$(LC_ALL=C sudo -V)
  grep -Eq '^sudo-rs([[:space:]]|$)' <<<"$sudo_version"
  printf 'PASS access-auth sudo-rs decline EOF switch dependency and rollback\n'
  access_sudo_ensure_classic <<<yes
else
  grep -Eq '^Sudo version ' <<<"$sudo_version"
  access_sudo_ensure_classic </dev/null
  [[ ! -d $VH_CHANGES ]] || [[ -z $(find "$VH_CHANGES" -mindepth 1 -maxdepth 1 -type d -print -quit) ]]
  printf 'PASS access-auth classic sudo without alternatives change\n'
fi

stage=baseline
expect_inert_dropin
access_expect_for root 127.0.0.1 permitrootlogin yes
start_sshd
python3 tests/integration/access-auth.py baseline "$work"
stage='login-identity'
python3 tests/integration/access-auth.py "$stage" "$work"
stage='create-user'
python3 tests/integration/access-auth.py "$stage" "$work"
stage='stage-one'
change_begin 'Integration access configuration'
record=$CHG_DIR
access_profile_track vhmaccess
access_sudo_track

access_ssh_preflight vhmaccess
access_sudo_preflight vhmaccess
access_ssh_apply vhmaccess
access_ssh_expect vhmaccess
access_sudo_apply vhmaccess "$ACCESS_GA_FILE"
access_sudo_verify vhmaccess "$ACCESS_GA_FILE"
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"
stage='verify-login'
: >"$record/guard"
printf '%s\n' "$(($(access_ticks) + 600 * $(getconf CLK_TCK)))" >"$record/access-expires"
printf '%s\n' vhmaccess >"$record/access-user"
printf '%s\n' login >"$record/access-phase"
python3 tests/integration/access-auth.py "$stage" "$work" --change "$CHG_ID"

stage='stage-two'
visudo --check >/dev/null 2>&1
access_disable_root vhmaccess
access_ssh_expect vhmaccess
expect_inert_dropin
access_expect_for vhmlegacy 127.0.0.1 permitrootlogin yes
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"
stage='verify-final'
printf '%s\n' final >"$record/access-phase"
python3 tests/integration/access-auth.py "$stage" "$work" --change "$CHG_ID"

stage='strong-admin-rollback'
change_restore_files "$record"
visudo --check >/dev/null 2>&1
restart_sshd
python3 tests/integration/access-auth.py rollback "$work"

stage=admin-wizard
python3 tests/integration/access-auth.py "$stage" "$work"

stage=objects
change_begin 'Integration object management profiles'
object_record=$CHG_DIR
access_profile_track vhmaccess
access_profile_apply vhmaccess key_password "$ACCESS_KEYS_DIR/vhmaccess" ''
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"
change_restore_files "$object_record"
restart_sshd
python3 tests/integration/access-auth.py rollback "$work"

stage=legacy-totp
change_begin 'Integration legacy root SSH TOTP'
legacy_record=$CHG_DIR
change_track "$SSHD_CONFIG"
change_track "$PAM_SSHD"
change_track "$GA_FILE"
install -m 600 "$ACCESS_SECRETS_DIR/root/totp" "$GA_FILE"
pam_set_auth_mode key_totp
sed -i -e 's/^PasswordAuthentication yes$/PasswordAuthentication no/' \
  -e 's/^AuthenticationMethods any$/AuthenticationMethods publickey,keyboard-interactive:pam/' "$SSHD_CONFIG"
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"
change_restore_files "$legacy_record"
restart_sshd
python3 tests/integration/access-auth.py rollback "$work"

for sudo_mode in root_totp user_password; do
  stage="$sudo_mode-configuration"
  change_begin "Integration administrator sudo mode $sudo_mode"
  mode_record=$CHG_DIR
  access_profile_track vhmaccess
  access_sudo_track "$sudo_mode"
  access_profile_preflight vhmaccess key_password_totp
  access_sudo_preflight vhmaccess "$sudo_mode" readonly
  access_profile_apply vhmaccess key_password_totp "$ACCESS_KEY_FILE" "$ACCESS_GA_FILE"
  access_sudo_apply vhmaccess "$ACCESS_SECRETS_DIR/root/sudo-totp" "$sudo_mode"
  access_profile_expect vhmaccess key_password_totp "$ACCESS_KEY_FILE"
  access_sudo_verify vhmaccess "$ACCESS_SECRETS_DIR/root/sudo-totp" "$sudo_mode"
  restart_sshd
  stage=${sudo_mode//_/-}
  python3 tests/integration/access-auth.py "$stage" "$work"
  if [[ $sudo_mode == root_totp ]]; then
    stage='root-totp-final'
    access_admin_whitelist vhmaccess key_password_totp
    access_single_expect vhmaccess
    restart_sshd
    python3 tests/integration/access-auth.py "$stage" "$work"
  fi
  stage="$sudo_mode-rollback"
  change_restore_files "$mode_record"
  visudo --check >/dev/null 2>&1
  restart_sshd
  python3 tests/integration/access-auth.py rollback "$work"
done

# Verify independent root/user PAM routes and multiple trailing Match blocks.
# This is a separate change after a complete rollback of the strong-admin mode.
stage=profiles
change_begin 'Integration independent user profiles'
profile_record=$CHG_DIR
for user in root vhmaccess vhmkey; do access_profile_track "$user"; done
# Keep the global root setting closed and prove the explicit root profile is scoped.
sed -i 's/^PermitRootLogin yes$/PermitRootLogin no/' "$SSHD_CONFIG"
access_expect_for root 127.0.0.1 permitrootlogin no
access_profile_preflight root key_totp
access_profile_apply root key_totp "$ACCESS_KEYS_DIR/root" "$ACCESS_SECRETS_DIR/root/totp" yes
access_profile_preflight vhmaccess password_totp
access_profile_apply vhmaccess password_totp '' "$ACCESS_SECRETS_DIR/vhmaccess/totp"
access_profile_preflight vhmkey key
access_profile_apply vhmkey key "$ACCESS_KEYS_DIR/vhmkey" ''
access_profile_expect root key_totp "$ACCESS_KEYS_DIR/root"
access_profile_expect vhmaccess password_totp
access_profile_expect vhmkey key "$ACCESS_KEYS_DIR/vhmkey"
access_expect_for root 127.0.0.1 permitrootlogin yes
access_expect_for vhmlegacy 127.0.0.1 permitrootlogin no
expect_inert_dropin
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"

# Updating one user must preserve root key+TOTP and the other user's key login.
stage='profiles-updated'
access_profile_preflight vhmaccess password
access_profile_apply vhmaccess password '' ''
access_profile_preflight vhmkey key_password
access_profile_apply vhmkey key_password "$ACCESS_KEYS_DIR/vhmkey" ''
access_profile_expect root key_totp "$ACCESS_KEYS_DIR/root"
access_profile_expect vhmaccess password
access_profile_expect vhmkey key_password "$ACCESS_KEYS_DIR/vhmkey"
access_expect_for root 127.0.0.1 permitrootlogin yes
expect_inert_dropin
restart_sshd
python3 tests/integration/access-auth.py "$stage" "$work"

stage='profile-rollback'
change_restore_files "$profile_record"
restart_sshd
python3 tests/integration/access-auth.py rollback "$work"
stage='single-user-allowlist'
for allow in root '*' 'root vhmlegacy'; do
  change_begin 'Integration single-user AllowUsers precedence'
  allowlist_record=$CHG_DIR
  access_profile_track vhmkey
  sed -i "1iAllowUsers $allow" "$SSHD_CONFIG"
  access_profile_apply vhmkey key_password_totp "$ACCESS_KEYS_DIR/vhmkey" "$ACCESS_SECRETS_DIR/vhmkey/totp"
  access_single_apply vhmkey
  access_profile_expect vhmkey key_password_totp "$ACCESS_KEYS_DIR/vhmkey"
  access_single_expect vhmkey
  change_restore_files "$allowlist_record"
done
printf 'PASS access-auth %s\n' "$stage"
stage='su-switch'
python3 tests/integration/access-auth.py "$stage" "$work"
echo 'PASS access-auth integration'
