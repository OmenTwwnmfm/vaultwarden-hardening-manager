#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
test_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$test_dir"' EXIT
fixture_owner=$(id -u)
export VH_LOG=/dev/null VH_STATE="$test_dir/state" VH_CONF="$test_dir/config" VH_LOCK="$test_dir/lock"
export VH_CHANGES="$test_dir/state/changes" ACCESS_PASSWD_FILE="$test_dir/passwd" ACCESS_SHELLS_FILE="$test_dir/shells"
export PAM_SU="$test_dir/pam/su" PAM_SU_L="$test_dir/pam/su-l" PAM_COMMON_AUTH="$test_dir/pam/common-auth"
# shellcheck source=scripts/vh-access.sh
source scripts/vh-access.sh

fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
_access_su_owner_uid() { printf '%s\n' "$fixture_owner"; }
trace="$test_dir/trace"
mkdir -p "$test_dir/pam" "$test_dir/bin" "$VH_CHANGES"
printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' 'loginuser:x:12345:12345::/home/loginuser:/bin/bash' \
  'adminuser:x:12346:12346::/home/adminuser:/bin/bash' >"$ACCESS_PASSWD_FILE"
printf '/bin/bash\n' >"$ACCESS_SHELLS_FILE"

fixture_pam() {
  printf 'auth sufficient pam_rootok.so\n@include common-auth\n@include common-account\n@include common-session\n' >"$PAM_SU"
  printf 'auth include su\naccount include su\npassword include su\nsession optional pam_keyinit.so force revoke\nsession include su\n' >"$PAM_SU_L"
  printf 'auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n' >"$PAM_COMMON_AUTH"
  printf 'account required pam_unix.so\n' >"$test_dir/pam/common-account"
  printf 'session required pam_unix.so\n' >"$test_dir/pam/common-session"
  chmod 755 "$test_dir/pam"
  chmod 644 "$PAM_SU" "$PAM_SU_L" "$PAM_COMMON_AUTH" "$test_dir/pam/common-account" "$test_dir/pam/common-session"
}

refuse_pam() {
  if access_su_pam_check >"$test_dir/output" 2>&1; then fail "$1"; fi
  grep -Fq 'su 安全预检拒绝' "$test_dir/output" || fail 'PAM refusal omitted its reason'
}

fixture_pam
sha256sum "$test_dir"/pam/* >"$test_dir/pam-before"
access_su_pam_check >"$test_dir/output" 2>&1 || { cat "$test_dir/output"; fail 'standard Debian su-l include rejected'; }
sha256sum --check --quiet "$test_dir/pam-before" || fail 'su PAM preflight modified authentication files'
cp "$PAM_SU" "$PAM_SU_L"
access_su_pam_check >"$test_dir/output" 2>&1 || fail 'Ubuntu copied su-l configuration rejected'
sed -i 's/@include common-auth/auth substack common-auth/' "$PAM_SU"
access_su_pam_check >"$test_dir/output" 2>&1 || fail 'standard common-auth substack rejected'

for service in su su-l common-auth common-account common-session; do
  fixture_pam
  printf 'auth sufficient pam_permit.so\n' >>"$test_dir/pam/$service"
  refuse_pam "authentication bypass accepted in $service"
done
for rule in 'auth sufficient pam_wheel.so trust' 'auth sufficient pam_unix.so' 'auth required pam_google_authenticator.so' '@include custom-auth'; do
  fixture_pam
  printf '%s\n' "$rule" >>"$PAM_SU"
  refuse_pam "custom su authentication accepted: $rule"
done
fixture_pam
printf 'auth sufficient pam_rootok.so\n' >"$PAM_SU"
refuse_pam 'su without password authentication accepted'
fixture_pam
printf 'auth include su\n' >"$PAM_SU"
refuse_pam 'recursive su authentication accepted'
fixture_pam
printf 'auth sufficient pam_rootok.so\\\n@include common-auth\n' >"$PAM_SU"
refuse_pam 'PAM continuation accepted'

for unsafe in writable-file writable-directory symlink-file symlink-directory traversal wrong-owner; do
  fixture_pam
  original_su=$PAM_SU original_login=$PAM_SU_L original_common=$PAM_COMMON_AUTH
  case $unsafe in
    writable-file) chmod 666 "$PAM_SU" ;;
    writable-directory) chmod 777 "$test_dir/pam" ;;
    symlink-file) mv "$PAM_SU" "$test_dir/pam/su-original"; ln -s "$test_dir/pam/su-original" "$PAM_SU" ;;
    symlink-directory)
      ln -s "$test_dir/pam" "$test_dir/pam-link"
      PAM_SU="$test_dir/pam-link/su" PAM_SU_L="$test_dir/pam-link/su-l" PAM_COMMON_AUTH="$test_dir/pam-link/common-auth"
      ;;
    traversal) PAM_SU="$test_dir/pam/../pam/su" ;;
    wrong-owner) fixture_owner=$((fixture_owner + 1)) ;;
  esac
  refuse_pam "unsafe PAM path accepted: $unsafe"
  if [[ $unsafe == wrong-owner ]]; then fixture_owner=$((fixture_owner - 1)); fi
  PAM_SU=$original_su PAM_SU_L=$original_login PAM_COMMON_AUTH=$original_common
  if [[ $unsafe == symlink-file ]]; then rm -f -- "$PAM_SU"; mv "$test_dir/pam/su-original" "$PAM_SU"; fi
  if [[ $unsafe == symlink-directory ]]; then rm -f -- "$test_dir/pam-link"; fi
done
fixture_pam

getent() {
  [[ $1 == passwd && $# == 2 ]] || return 1
  if [[ $2 == root && -n ${fixture_root_nss:-} ]]; then
    printf '%s\n' "$fixture_root_nss"
    return
  fi
  awk -F: -v user="$2" '$1 == user { print; found=1 } END { if (!found) exit 2 }' "$ACCESS_PASSWD_FILE"
}
passwd() {
  [[ $1 == -S && $# == 2 ]] || fail 'noninteractive account password mutation attempted'
  printf '%s %s 2026-12-06 0 99999 7 -1\n' "$2" "${fixture_password:-P}"
}
id() {
  [[ $1 == -nG && $# == 2 ]] || return 1
  printf '%s\n' "${fixture_groups:-loginuser}"
}
sudo() {
  printf '%s\n' "$*" >>"$trace"
  if [[ $* == '-n -l -U adminuser -u root -- /bin/sh' ]]; then
    [[ ${fixture_admin:-1} == 1 ]]
    return
  fi
  [[ $1 == -n && $2 == -l && $3 == -U && $# == 4 && $LC_ALL == C ]] || return 1
  case ${fixture_sudo:-denied} in
    denied|sudo-rs-denied) printf 'User %s is not allowed to run sudo on testhost.\n' "$4"; return "${fixture_sudo_exit:-0}" ;;
    granted) printf 'User %s may run the following commands on testhost:\n    (root) /usr/bin/id\n' "$4" ;;
    mixed) printf 'User %s may run the following commands on testhost:\nUser %s is not allowed to run sudo on testhost.\n' "$4" "$4" ;;
    other-user) printf 'User someoneelse is not allowed to run sudo on testhost.\n' ;;
    error) printf 'sudo: policy initialization failed\n' >&2; return 1 ;;
    silent) return 1 ;;
    *) fail 'unexpected sudo fixture mode' ;;
  esac
}

for fixture_sudo in denied sudo-rs-denied; do
  for fixture_sudo_exit in 0 1; do
    : >"$trace"
    access_su_unprivileged loginuser >"$test_dir/output" 2>&1 || fail 'explicit no-sudo result rejected'
    [[ $(<"$trace") == '-n -l -U loginuser' ]] || fail 'no-sudo check tried to rewrite or inspect implementation-specific sudo configuration'
  done
done
unset fixture_sudo_exit
for fixture_sudo in granted mixed other-user error silent; do
  access_su_unprivileged loginuser >"$test_dir/output" 2>&1 && fail "unconfirmed no-sudo account accepted: $fixture_sudo"
done
fixture_sudo=denied
for group in sudo wheel admin docker lxd incus disk; do
  fixture_groups="loginuser $group"
  : >"$trace"
  access_su_unprivileged loginuser >"$test_dir/output" 2>&1 && fail "privileged group accepted: $group"
  [[ ! -s $trace ]] || fail 'privileged group continued to sudo inspection'
done
fixture_groups=loginuser

cat >"$test_dir/bin/su" <<'SH'
#!/bin/sh
if [ "$#" -eq 1 ] && [ "$1" = --help ]; then
  printf '%s\n' "${VHM_FIXTURE_SU_HELP:---pty}"
  exit 0
fi
exit 1
SH
chmod 4755 "$test_dir/bin/su"
export PATH="$test_dir/bin:$PATH"
access_safe_path() { [[ $1 == "$test_dir/bin/su" ]]; }
: >"$trace"
access_su_target_check loginuser root >"$test_dir/output" 2>&1 || { cat "$test_dir/output"; fail 'valid root target rejected'; }
[[ ! -s $trace ]] || fail 'root target unnecessarily required sudo'
cp "$ACCESS_PASSWD_FILE" "$test_dir/passwd-before"
for invalid in duplicate-root duplicate-uid nss-mismatch wrong-uid missing-root disabled-shell unlisted-shell; do
  cp "$test_dir/passwd-before" "$ACCESS_PASSWD_FILE"
  case $invalid in
    duplicate-root) head -n1 "$test_dir/passwd-before" >>"$ACCESS_PASSWD_FILE" ;;
    duplicate-uid) printf 'otherroot:x:0:0::/root:/bin/bash\n' >>"$ACCESS_PASSWD_FILE" ;;
    nss-mismatch) fixture_root_nss='root:x:0:0:other:/root:/bin/bash' ;;
    wrong-uid) sed -i 's/^root:x:0:/root:x:1:/' "$ACCESS_PASSWD_FILE" ;;
    missing-root) sed -i '/^root:/d' "$ACCESS_PASSWD_FILE" ;;
    disabled-shell) sed -i 's@^root:.*@root:x:0:0:root:/root:/bin/false@' "$ACCESS_PASSWD_FILE" ;;
    unlisted-shell) sed -i 's@^root:.*@root:x:0:0:root:/root:/bin/sh@' "$ACCESS_PASSWD_FILE" ;;
  esac
  access_su_target_check loginuser root >"$test_dir/output" 2>&1 && fail "unsafe root identity accepted: $invalid"
  unset fixture_root_nss
done
cp "$test_dir/passwd-before" "$ACCESS_PASSWD_FILE"
access_su_target_check loginuser adminuser >"$test_dir/output" 2>&1 || fail 'existing sudo administrator target rejected'
[[ $(<"$trace") == '-n -l -U adminuser -u root -- /bin/sh' ]] || fail 'administrator target was not checked for root management permission'
for fixture_password in L NP; do
  access_su_target_check loginuser root >"$test_dir/output" 2>&1 && fail "unusable root target password accepted: $fixture_password"
  access_su_target_check loginuser adminuser >"$test_dir/output" 2>&1 && fail "unusable administrator password accepted: $fixture_password"
done
fixture_password=P fixture_admin=0
access_su_target_check loginuser adminuser >"$test_dir/output" 2>&1 && fail 'nonadministrator su target accepted'
fixture_admin=1
access_su_target_check loginuser loginuser >"$test_dir/output" 2>&1 && fail 'SSH login user accepted as its own elevation target'
access_su_target_check loginuser missinguser >"$test_dir/output" 2>&1 && fail 'unknown elevation target accepted'
chmod 755 "$test_dir/bin/su"
access_su_target_check loginuser root >"$test_dir/output" 2>&1 && fail 'non-setuid su binary accepted'
chmod 4755 "$test_dir/bin/su"
VHM_FIXTURE_SU_HELP='unsupported fixture su' access_su_target_check loginuser root >"$test_dir/output" 2>&1 && fail 'su without --pty support accepted'

record_id=20261206-120000-12345
[[ $(access_su_command root "$record_id" login) == "/usr/local/bin/vhm access-verify $record_id login" ]] || fail 'root verification command changed'
[[ $(access_su_command adminuser "$record_id" final) == "sudo -k /usr/local/bin/vhm access-verify $record_id final" ]] || fail 'administrator verification command did not force a fresh sudo authentication'

(
  access_single_user() { printf 'loginuser\n'; }
  access_active() { printf 'legacy-check\n' >>"$trace"; return 1; }
  ga_install() { printf 'install\n' >>"$trace"; return 1; }
  : >"$trace"
  access_setup loginuser >"$test_dir/output" 2>&1 && fail 'single-user gate accepted the legacy sudo migration'
  grep -Fq '已有无 sudo 的唯一 SSH 用户方案' "$test_dir/output" || fail 'legacy migration did not explain its conflict with single-user SSH'
  [[ ! -s $trace ]] || fail 'conflicting legacy migration continued to preflight or mutation'
  access_active() { return 1; }
  access_su_setup loginuser root >"$test_dir/output" 2>&1 && fail 'single-user gate accepted a second su migration'
  grep -Fq '已有活动的普通管理员或唯一 SSH 用户方案' "$test_dir/output" || fail 'second su migration did not explain the active scheme'
  [[ ! -s $trace ]] || fail 'conflicting su migration continued to installation'
  access_single_user() { return 1; }
  access_active() { return 0; }
  access_su_setup loginuser root >"$test_dir/output" 2>&1 && fail 'legacy administrator scheme accepted an overlapping su migration'
  [[ ! -s $trace ]] || fail 'overlapping su migration continued to installation'
) || exit 1

(
  ACCESS_KEYS_DIR="$test_dir/setup-keys" ACCESS_SECRETS_DIR="$test_dir/setup-secrets" SUDOERS_DIR="$test_dir/setup-sudoers"
  mkdir -p "$ACCESS_KEYS_DIR" "$ACCESS_SECRETS_DIR/loginuser" "$SUDOERS_DIR"
  printf 'fixture-key\n' >"$ACCESS_KEYS_DIR/loginuser"
  printf 'fixture-secret\n' >"$ACCESS_SECRETS_DIR/loginuser/totp"
  access_active() { return 1; }
  access_single_user() { return 1; }
  access_su_unprivileged() { return 0; }
  access_su_target_check() { return 0; }
  ga_install() { return 0; }
  access_ssh_preflight() { return 0; }
  access_single_preflight() { return 0; }
  time_synced() { return 0; }
  access_safe_path() { return 0; }
  ssh-keygen() { return 0; }
  confirm_yes() { return 0; }
  sshd_eff_for() { printf 'permitrootlogin yes\n'; }
  change_begin() { CHG_DIR=$flow_record; mkdir -p "$CHG_DIR"; }
  access_profile_track() { return 0; }
  change_track() { printf '%s\n' "$1" >>"$CHG_DIR/tracked"; }
  guard_start() { printf 'guard-stop\n' >>"$CHG_DIR/reached"; return 1; }
  for scenario in root managed-admin unmanaged-admin; do
    flow_record="$test_dir/setup-$scenario"
    target=adminuser
    rm -f -- "$SUDOERS_DIR/90-vhm-admin-$target"
    if [[ $scenario == root ]]; then target=root; fi
    if [[ $scenario == managed-admin ]]; then : >"$SUDOERS_DIR/90-vhm-admin-$target"; fi
    access_su_setup loginuser "$target" >"$test_dir/output" 2>&1 && fail 'fixture guard refusal was ignored'
    [[ -f $flow_record/reached && $(<"$flow_record/access-target") == "$target" ]] || { cat "$test_dir/output"; fail "setup did not reach guarded snapshot phase: $scenario"; }
    if [[ $scenario == managed-admin ]]; then
      [[ -f $flow_record/admin-required && $(<"$flow_record/admin-required") == "$SUDOERS_DIR/90-vhm-admin-$target" ]] || fail 'su migration did not preserve its administrator grant dependency'
    else
      [[ ! -e $flow_record/admin-required ]] || fail "su migration invented an administrator grant dependency: $scenario"
    fi
  done
) || exit 1

(
  CHG_DIR="$test_dir/cutover" ACCESS_USER=loginuser
  mkdir -p "$CHG_DIR"
  access_su_unprivileged() { printf 'user-check\n' >>"$trace"; [[ ${deny_user:-0} == 0 ]]; }
  access_su_target_check() { printf 'target-check\n' >>"$trace"; [[ ${deny_target:-0} == 0 ]]; }
  access_single_apply() { printf 'apply\n' >>"$trace"; }
  access_single_expect() { printf 'verify\n' >>"$trace"; }
  ssh_reload() { printf 'reload\n' >>"$trace"; }
  for state in rolled_back confirmed rollback_failed; do
    printf '%s\n' "$state" >"$CHG_DIR/status"
    : >"$trace"
    access_su_cutover root "$((SECONDS + 60))" && fail "ended migration resumed SSH cutover: $state"
    [[ ! -s $trace ]] || fail 'ended migration continued to mutation or authentication checks'
  done
  printf 'pending\n' >"$CHG_DIR/status"
  : >"$trace"
  access_su_cutover root "$SECONDS" && fail 'expired migration resumed SSH cutover'
  [[ ! -s $trace ]] || fail 'expired migration continued to mutation or authentication checks'
  for denied in user target; do
    deny_user=0 deny_target=0
    if [[ $denied == user ]]; then deny_user=1; else deny_target=1; fi
    : >"$trace"
    access_su_cutover root "$((SECONDS + 60))" && fail "lost $denied authorization accepted at SSH cutover"
    grep -Eq '^(apply|verify|reload)$' "$trace" && fail 'SSH cutover mutated configuration after authorization changed'
  done
  deny_user=0 deny_target=0
  : >"$trace"
  access_su_cutover root "$((SECONDS + 60))" || fail 'valid pending SSH cutover refused'
  [[ $(<"$trace") == $'user-check\ntarget-check\napply\nverify\nreload' ]] || fail 'SSH cutover skipped its fresh authorization and effective-state checks'
) || exit 1

record_dir="$VH_CHANGES/$record_id"
mkdir -p "$record_dir"
printf 'su\n' >"$record_dir/access-kind"
: >"$record_dir/guard"
vh_systemctl() { return 1; }
for state in pending confirmed rollback_failed; do
  printf '%s\n' "$state" >"$record_dir/status"
  change_protected "$record_id" || fail "active su cutover history was deletable: $state"
  change_delete "$record_id" && fail "active su cutover record was deleted: $state"
done
printf 'rolled_back\n' >"$record_dir/status"
change_protected "$record_id" && fail 'rolled-back su cutover remained protected'
change_delete "$record_id" || fail 'rolled-back su record could not be deleted'
[[ ! -e $record_dir ]] || fail 'rolled-back su record retained after explicit deletion'

printf 'PASS access-su\n'
