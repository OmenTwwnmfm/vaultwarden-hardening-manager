#!/usr/bin/env bash
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
test_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$test_dir"' EXIT
chmod 755 "$test_dir"
export VH_LOG=/dev/null VH_STATE="$test_dir/state" VH_CONF="$test_dir/config" VH_LOCK="$test_dir/lock"
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
# shellcheck source=scripts/lib/access-profiles.sh
source scripts/lib/access-profiles.sh

fail() { echo "FAIL $*" >&2; exit 1; }
_access_profile_owner_uid() { id -u; }
_access_profile_modules() { return 0; }
sshd_test() { return 0; }
sshd_eff() { : >"$work/global-fallback"; return 1; }

fixture() {
  work="$test_dir/$1"
  mkdir -p "$work/pam" "$work/sshd_config.d" "$work/keys" "$work/secrets" "$work/state" || fail 'fixture directories'
  chmod 755 "$work" "$work/pam" "$work/sshd_config.d" "$work/keys"
  chmod 700 "$work/state" "$work/secrets"
  SSHD_CONFIG="$work/sshd_config" PAM_SSHD="$work/pam/sshd"
  PAM_ACCESS_SSH="$work/pam/vhm-access-ssh" PAM_ACCESS_LEGACY="$work/pam/vhm-access-ssh-legacy"
  PAM_COMMON_AUTH="$work/pam/common-auth" PAM_PROFILE_PREFIX="$work/pam/vhm-ssh-user-"
  ACCESS_PROFILES_STATE="$work/state/profiles.json" VH_STATE="$work/state"
  printf 'Include %s/*.conf\nUsePAM yes\nPermitRootLogin no\nSubsystem sftp internal-sftp\n' "$work/sshd_config.d" >"$SSHD_CONFIG"
  printf '@include common-auth\naccount required pam_nologin.so\n@include common-account\n@include common-password\n@include common-session\n@include common-session-noninteractive\n' >"$PAM_SSHD"
  printf 'auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n' >"$PAM_COMMON_AUTH"
  local user
  for user in root alice bob carol dave; do
    mkdir -p "$work/secrets/$user"
    chmod 700 "$work/secrets/$user"
    python3 - "$work/secrets/$user/totp" <<'PY' || fail 'fixture TOTP creation'
import base64, pathlib, secrets, sys
pathlib.Path(sys.argv[1]).write_text(base64.b32encode(secrets.token_bytes(20)).decode() + '\n" TOTP_AUTH\n', encoding='ascii')
PY
    chmod 600 "$work/secrets/$user/totp"
    printf 'fixture-public-key\n' >"$work/keys/$user"
    chmod 644 "$work/keys/$user"
  done
  fake_methods=publickey,keyboard-interactive:pam fake_password=no fake_pubkey=yes fake_kbd=yes fake_usepam=yes fake_context_fail=0
  fake_key="$work/keys/alice"
}

apply() {
  local user=$1 mode=$2
  access_profile_preflight "$user" "$mode" >"$work/output" 2>&1 &&
    access_profile_apply "$user" "$mode" "$work/keys/$user" "$work/secrets/$user/totp" >>"$work/output" 2>&1 || {
    cat "$work/output"; fail "apply $user $mode";
  }
}

fixture modes
# 没有指定 root 策略参数时，独立 profile 不改变原有 root SSH 禁止设置。
for mode in password key password_totp key_totp key_password key_password_totp; do
  apply root "$mode"
  apply alice "$mode"
  [[ $(access_profile_get root) == "$mode" && $(access_profile_get alice) == "$mode" ]] || fail 'independent profile metadata'
  grep -Fxq 'PermitRootLogin no' "$SSHD_CONFIG" || fail 'root SSH prohibition changed'
  [[ $(grep -ci 'permitrootlogin' "$SSHD_CONFIG") == 1 ]] || fail 'a Match block reopened root SSH'
done
[[ $(grep -c '^Match User root$' "$SSHD_CONFIG") == 1 ]] || fail 'root Match duplicated on update'
[[ $(grep -c '^Match User alice$' "$SSHD_CONFIG") == 1 ]] || fail 'ordinary-user Match duplicated on update'
grep -Fxq 'Subsystem sftp internal-sftp' "$SSHD_CONFIG" || fail 'global-only directive changed'
[[ $(grep -n '^Match ' "$SSHD_CONFIG" | head -n1 | cut -d: -f1) -gt $(grep -n '^Subsystem ' "$SSHD_CONFIG" | cut -d: -f1) ]] || fail 'Match precedes global configuration'
for include in 'account include common-account' 'password include common-password' 'session include common-session' 'session include common-session-noninteractive'; do
  grep -Fxq "$include" "$PAM_SSHD" || fail "missing scoped PAM include: $include"
done
grep -Eq '^[[:space:]]*@include' "$PAM_SSHD" && fail 'PAM retained an unscoped include'
[[ $(stat -c %a "$ACCESS_PROFILES_STATE") == 600 ]] || fail 'metadata is not private'

fixture inactive-dropins
printf 'UsePAM yes\nPermitRootLogin no\nPort 2222\nSubsystem sftp internal-sftp\n' >"$SSHD_CONFIG"
printf 'AllowUsers root\nPort 4321\n' >"$work/sshd_config.d/local.conf"
cp "$work/sshd_config.d/local.conf" "$work/inactive-dropin"
access_profile_apply root key "$work/keys/root" '' prohibit-password || fail 'root-only policy on legacy configuration'
grep -Eiq '^[[:space:]]*Include' "$SSHD_CONFIG" && fail 'root profile activated an inactive drop-in'
grep -Fxq 'PermitRootLogin no' "$SSHD_CONFIG" || fail 'root profile changed global settings'
awk '$1 == "Match" { user = $3 } $1 == "PermitRootLogin" && user == "root" && $2 == "prohibit-password" { found = 1 } END { exit !found }' "$SSHD_CONFIG" || fail 'root profile failed to scope its policy to root'
cmp -s "$work/sshd_config.d/local.conf" "$work/inactive-dropin" || fail 'root profile changed an inactive drop-in'
apply alice key_password_totp
access_profile_disable_root alice || fail 'disable root after setting an independent root profile'
apply bob key
awk '$1 == "Match" { user = $3 } $1 == "PermitRootLogin" && user == "root" && $2 == "no" { found = 1 } END { exit !found }' "$SSHD_CONFIG" || fail 'ordinary profile reopened disabled root SSH'
access_profile_apply root key "$work/keys/root" '' prohibit-password >"$work/output" 2>&1 && fail 'root reopened without rolling back administrator migration'

fixture standalone-root
printf 'Port 2222\nPermitRootLogin yes\nSubsystem sftp internal-sftp\n' >"$SSHD_CONFIG"
cp "$SSHD_CONFIG" "$work/sshd-before"
PAM_SSHD="$work/missing-pam" PAM_COMMON_AUTH="$work/missing-common-auth"
VH_CHANGES="$work/state/changes"
access_root_preflight || fail 'standalone root preflight required PAM'
[[ ! -e $ACCESS_PROFILES_STATE ]] || fail 'standalone root preflight wrote state'
change_begin 'Standalone root gate' sshd >/dev/null
access_root_track || fail 'standalone root snapshot'
[[ $(awk -F '\t' '{print $5}' "$CHG_DIR/files.tsv") == "$SSHD_CONFIG"$'\n'"$ACCESS_PROFILES_STATE" ]] || fail 'standalone root gate tracked unrelated files'
access_root_apply || fail 'standalone root gate with no profiles or PAM'
[[ $(access_root_policy) == no && -z $(access_profile_list) ]] || fail 'standalone root gate metadata'
grep -Fxq 'PermitRootLogin yes' "$SSHD_CONFIG" || fail 'standalone root gate changed the global policy'
grep -Eq '^[[:space:]]+PermitRootLogin no$' "$SSHD_CONFIG" || fail 'standalone root gate did not disable root SSH'
[[ ! -e $PAM_SSHD && ! -e $PAM_ACCESS_LEGACY ]] || fail 'standalone root gate wrote PAM'
access_root_preflight && access_root_apply || fail 'existing standalone gate could not be rechecked'
change_restore_files "$CHG_DIR" || fail 'standalone root rollback'
cmp -s "$SSHD_CONFIG" "$work/sshd-before" && [[ ! -e $ACCESS_PROFILES_STATE ]] || fail 'standalone root rollback did not restore the initial state'

fixture root-then-profile
cp "$PAM_SSHD" "$work/pam-before"
access_root_preflight && access_root_apply || fail 'standalone root gate before first profile'
cmp -s "$PAM_SSHD" "$work/pam-before" || fail 'standalone root gate changed existing PAM'
apply alice password_totp
[[ $(access_root_policy) == no && $(access_profile_get alice) == password_totp ]] || fail 'first profile lost standalone root gate'
access_profile_apply root password '' '' yes >"$work/output" 2>&1 && fail 'root mode re-enabled standalone root gate'

fixture profile-then-root
access_profile_apply root key "$work/keys/root" '' prohibit-password || fail 'configure root before standalone gate'
apply bob key
cp "$PAM_SSHD" "$work/pam-before"
cp "$(access_profile_pam bob)" "$work/bob-before"
access_root_preflight && access_root_apply || fail 'standalone root gate with existing profiles'
[[ $(access_root_policy) == no && $(access_profile_get root) == key && $(access_profile_get bob) == key ]] || fail 'standalone gate overwrote profiles'
cmp -s "$PAM_SSHD" "$work/pam-before" && cmp -s "$(access_profile_pam bob)" "$work/bob-before" || fail 'standalone root gate rewrote profile PAM'

fixture coexist
apply root key_totp
apply alice password_totp
apply bob key
apply carol key_password_totp
apply dave key_password
[[ $(access_profile_list | wc -l) == 5 ]] || fail 'multi-user metadata lost entries'
access_profile_verify dave key_password "$work/keys/dave" '' || fail 'key-password profile verification'
grep -Fxq 'auth substack common-auth' "$(access_profile_pam dave)" || fail 'key-password PAM password route missing'
grep -Fq pam_google_authenticator "$(access_profile_pam dave)" && fail 'key-password unexpectedly requires TOTP'
awk '$1 == "Match" { user = $3 } user == "dave" && $1 == "AuthenticationMethods" && $2 == "publickey,password" { found = 1 } END { exit !found }' "$SSHD_CONFIG" || fail 'key-password SSH sequence missing'
access_profile_verify carol key_password_totp "$work/keys/carol" "$work/secrets/carol/totp" || fail 'expected existing strong SSH profile was not verified'
access_profile_verify carol key_totp "$work/keys/carol" "$work/secrets/carol/totp" >"$work/output" 2>&1 && fail 'wrong profile mode verified'
access_profile_verify carol key_password_totp "$work/keys/alice" "$work/secrets/carol/totp" >"$work/output" 2>&1 && fail 'foreign key path verified'
access_profile_verify carol key_password_totp "$work/keys/carol" "$work/secrets/alice/totp" >"$work/output" 2>&1 && fail 'foreign TOTP path verified'
cp "$(access_profile_pam root)" "$work/root-helper-before"
cp "$(access_profile_pam carol)" "$work/carol-helper-before"
apply alice password
cmp -s "$(access_profile_pam root)" "$work/root-helper-before" || fail 'ordinary-user update changed root authentication'
cmp -s "$(access_profile_pam carol)" "$work/carol-helper-before" || fail 'ordinary-user update weakened strong administrator'
python3 - "$PAM_SSHD" "$PAM_ACCESS_LEGACY" "$work/pam" "$ACCESS_PROFILES_STATE" <<'PY' || fail 'multi-user PAM authentication routing'
import json, pathlib, re, sys
service, legacy, directory, metadata = map(pathlib.Path, sys.argv[1:])
auth = []
for raw in service.read_text().splitlines():
    line = raw.strip()
    if line.startswith('auth '):
        parsed = re.fullmatch(r'auth\s+(\[[^]]+\]|\S+)\s+(\S+)(?:\s+(.*))?', line)
        assert parsed, line
        auth.append(parsed.groups())
def dispatch(user, password=True, totp=True, condition_error=False, condition_ignore=False, phase='auth'):
    position, required_ok, visited = 0, True, []
    while position < len(auth):
        control, module, args = auth[position]
        if module == 'pam_succeed_if.so':
            name = re.search(r'\buser = (\S+)', args)[1]
            # libpam uses the cached authenticate result for routing when it exists.
            outcome = ('service_err' if condition_error else 'ignore' if condition_ignore or phase == 'uncached-setcred'
                       else 'success' if user == name else 'auth_err')
        elif module == 'pam_deny.so':
            visited.append(module)
            outcome = 'auth_err' if phase == 'auth' else 'cred_err'
        elif module == 'pam_permit.so':
            visited.append(module)
            outcome = 'success'
        else:
            assert control == 'substack', (control, module)
            visited.append(module)
            content = (directory / module).read_text()
            if phase == 'auth':
                if re.search(r'^(?:@include common-auth|auth substack common-auth)$', content, re.M):
                    required_ok &= password
                if re.search(r'^auth required pam_google_authenticator\.so\b', content, re.M):
                    required_ok &= totp
            position += 1
            continue
        actions = dict(re.findall(r'(\w+)=(\w+)', control))
        result = actions.get(outcome, actions.get('default', 'bad'))
        if result.isdigit():
            position += int(result)
        elif result == 'done':
            return required_ok, visited
        elif result not in ('ignore', 'ok'):
            return False, visited
        position += 1
    return required_ok, visited
profiles = json.loads(metadata.read_text())['profiles']
for user, profile in profiles.items():
    expected = 'vhm-ssh-user-' + user
    assert dispatch(user) == (True, [expected]), (user, dispatch(user))
    needs_password = profile['mode'] in ('password', 'password_totp', 'key_password', 'key_password_totp') or profile['mode'] == 'key'
    needs_totp = profile['mode'].endswith('_totp')
    assert dispatch(user, password=False)[0] == (not needs_password), user
    assert dispatch(user, totp=False)[0] == (not needs_totp), user
    assert not dispatch(user, condition_error=True)[0], user
    assert dispatch(user, condition_ignore=True) == (False, ['pam_deny.so']), user
    assert dispatch(user, phase='cached-setcred') == (True, [expected]), user
    assert dispatch(user, phase='uncached-setcred') == (True, ['pam_deny.so', 'pam_permit.so']), user
assert dispatch('unmanaged') == (True, [legacy.name])
assert not dispatch('unmanaged', password=False)[0]
assert dispatch('unmanaged', phase='cached-setcred') == (True, [legacy.name])
assert dispatch('unmanaged', phase='uncached-setcred') == (True, ['pam_deny.so', 'pam_permit.so'])
assert profiles['carol']['mode'] == 'key_password_totp'
assert 'auth substack common-auth' in (directory / 'vhm-ssh-user-carol').read_text()
assert 'nullok' not in (directory / 'vhm-ssh-user-carol').read_text()
PY

# 精确检查指定用户真实上下文；认证方法空格替代是 OR，必须拒绝。
sshd_eff_for() {
  printf '%s\n' "$1" >>"$work/contexts"
  ((fake_context_fail == 0)) || return 1
  printf 'authenticationmethods %s\npasswordauthentication %s\npubkeyauthentication %s\nkbdinteractiveauthentication %s\nusepam %s\npermitemptypasswords no\nauthorizedkeysfile %s\n' \
    "$fake_methods" "$fake_password" "$fake_pubkey" "$fake_kbd" "$fake_usepam" "$fake_key"
  [[ -z ${fake_allowusers:-} ]] || printf 'allowusers %s\n' "$fake_allowusers"
  [[ -z ${fake_permitroot:-} ]] || printf 'permitrootlogin %s\n' "$fake_permitroot"
  return 0
}
access_profile_expect alice key_totp "$fake_key" || fail 'valid exact authentication sequence'
for fake_methods in any publickey 'publickey keyboard-interactive:pam' 'publickey,keyboard-interactive:pam publickey'; do
  access_profile_expect alice key_totp "$fake_key" >"$work/output" 2>&1 && fail "accepted alternative: $fake_methods"
done
fake_methods=publickey,keyboard-interactive:pam fake_context_fail=1
access_profile_expect alice key_totp "$fake_key" >"$work/output" 2>&1 && fail 'failed user context accepted'
[[ ! -e $work/global-fallback ]] || fail 'context verification fell back to global display'
fake_methods=publickey,password fake_context_fail=0 fake_password=yes fake_kbd=no fake_key="$work/keys/dave"
access_profile_expect dave key_password "$fake_key" || fail 'key-password effective SSH settings'
fake_password=no
access_profile_expect dave key_password "$fake_key" >"$work/output" 2>&1 && fail 'key-password disabled password accepted'
fake_password=yes fake_methods='publickey password'
access_profile_expect dave key_password "$fake_key" >"$work/output" 2>&1 && fail 'key-password OR authentication accepted'

fixture single-user
access_single_user >/dev/null && fail 'single-user gate reported before activation'
access_single_preflight alice || fail 'single-user preflight before creating profile'
[[ ! -e $ACCESS_PROFILES_STATE ]] || fail 'single-user preflight wrote configuration'
access_single_apply alice >"$work/output" 2>&1 && fail 'single-user gate allowed an unconfigured account'
access_profile_apply root key "$work/keys/root" '' prohibit-password || fail 'root profile before single-user gate'
apply alice key_password_totp
apply bob key
cp "$PAM_SSHD" "$work/pam-before"
cp "$(access_profile_pam root)" "$work/root-before"
cp "$(access_profile_pam alice)" "$work/alice-before"
VH_CHANGES="$work/state/changes"
change_begin 'Single SSH account gate' sshd >/dev/null
access_root_track || fail 'single-user gate snapshot'
access_single_preflight alice && access_single_apply alice || fail 'single-user gate installation'
[[ $(access_single_user) == alice && $(access_root_policy) == no ]] || fail 'single-user gate metadata'
grep -A2 -Fx '# BEGIN vhm user profiles' "$SSHD_CONFIG" | tail -n2 | cmp -s - <(printf 'Match all\n    AllowUsers alice\n') || fail 'single-user AllowUsers is not scoped before user profiles'
cmp -s "$PAM_SSHD" "$work/pam-before" && cmp -s "$(access_profile_pam root)" "$work/root-before" &&
  cmp -s "$(access_profile_pam alice)" "$work/alice-before" || fail 'single-user gate changed PAM'
[[ $(access_profile_get bob) == key ]] || fail 'single-user gate removed another profile'
access_single_apply root >"$work/output" 2>&1 && fail 'single-user gate accepted root as SSH entry'
access_single_apply bob >"$work/output" 2>&1 && fail 'single-user gate switched entry account'
for mode in password key password_totp key_totp; do
  access_profile_preflight alice "$mode" >"$work/output" 2>&1 && fail "single SSH entry downgraded to $mode"
  access_profile_apply alice "$mode" "$work/keys/alice" "$work/secrets/alice/totp" >"$work/output" 2>&1 && fail "single SSH entry applied downgrade to $mode"
done
access_profile_apply root key "$work/keys/root" '' prohibit-password >"$work/output" 2>&1 && fail 'single-user gate reopened root SSH'
change_restore_files "$CHG_DIR" || fail 'single-user gate rollback'
access_single_user >/dev/null && fail 'single-user rollback retained gate metadata'
[[ $(access_root_policy) == prohibit-password ]] || fail 'single-user rollback lost original root policy'
cmp -s "$PAM_SSHD" "$work/pam-before" && cmp -s "$(access_profile_pam alice)" "$work/alice-before" || fail 'single-user rollback changed PAM'
access_single_apply alice || fail 'single-user gate reactivation'
apply bob password
access_root_apply && access_profile_disable_root alice && apply alice key_password_totp || fail 'updating profiles with active single-user gate'
[[ $(access_single_user) == alice && $(access_root_policy) == no && $(access_profile_get bob) == password ]] || fail 'normal operations lost single-user policy'
fake_allowusers=alice fake_permitroot=no fake_key="$work/keys/alice"
access_single_expect alice || fail 'exact effective single-user allowlist'
for fake_allowusers in root 'alice root' '*' 'alice alice'; do
  access_single_expect alice >"$work/output" 2>&1 && fail "accepted widened effective allowlist $fake_allowusers"
done
fake_allowusers=alice fake_permitroot=yes
access_single_expect alice >"$work/output" 2>&1 && fail 'single-user acceptance allowed root SSH'
fake_permitroot=no fake_context_fail=1
access_single_expect alice >"$work/output" 2>&1 && fail 'single-user acceptance ignored failed SSH context'
fake_context_fail=0 fake_allowusers='' fake_permitroot=''

fixture single-user-drift
apply alice key_password_totp
access_single_apply alice || fail 'single-user drift fixture setup'
sed -i 's/AllowUsers alice/AllowUsers alice bob/' "$SSHD_CONFIG"
access_single_preflight alice >"$work/output" 2>&1 && fail 'single-user preflight accepted widened managed block'
access_profile_apply bob key "$work/keys/bob" '' >"$work/output" 2>&1 && fail 'ordinary update accepted drifted single-user gate'

for invalid in root absent weak policy empty unknown; do
  fixture "single-user-invalid-$invalid"
  apply alice key_password_totp
  access_single_apply alice || fail 'single-user invalid metadata fixture setup'
  python3 - "$ACCESS_PROFILES_STATE" "$invalid" <<'PY' || fail 'invalid single-user metadata fixture'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
data = json.loads(path.read_text())
kind = sys.argv[2]
if kind == 'root':
    data['ssh_user'] = 'root'
elif kind == 'absent':
    data['ssh_user'] = 'bob'
elif kind == 'weak':
    data['profiles']['alice']['mode'] = 'password_totp'
    data['profiles']['alice']['key'] = ''
elif kind == 'policy':
    data['root_policy'] = 'yes'
elif kind == 'empty':
    data['ssh_user'] = ''
elif kind == 'unknown':
    data['unrecognized'] = True
path.write_text(json.dumps(data))
PY
  access_single_user >"$work/output" 2>&1 && fail "accepted invalid single-user metadata: $invalid"
  access_root_apply >"$work/output" 2>&1 && fail "root operation accepted invalid single-user metadata: $invalid"
done

fixture snapshot
apply root key_totp
tracked="$work/tracked"
change_track() { printf '%s\n' "$1" >>"$tracked"; }
access_profile_track alice || fail 'profile snapshot enumeration'
for path in "$SSHD_CONFIG" "$PAM_SSHD" "$PAM_ACCESS_LEGACY" "$ACCESS_PROFILES_STATE" "$(access_profile_pam root)" "$(access_profile_pam alice)"; do
  grep -Fxq "$path" "$tracked" || fail "snapshot missing $path"
done

fixture legacy-totp
printf '#vhm# @include common-auth\nauth required pam_google_authenticator.so\n@include common-account\n@include common-session\n' >"$PAM_SSHD"
apply alice password_totp
grep -Fxq '#vhm# @include common-auth' "$PAM_ACCESS_LEGACY" || fail 'legacy commented password restored unexpectedly'
grep -Fxq 'auth required pam_google_authenticator.so' "$PAM_ACCESS_LEGACY" || fail 'legacy TOTP was removed'

fixture unmanaged-match
printf 'Include %s/nested.conf\n' "$work" >"$work/sshd_config.d/local.conf"
printf 'Match User bob\n  PasswordAuthentication yes\n' >"$work/nested.conf"
access_profile_preflight alice key >"$work/output" 2>&1 && fail 'unmanaged recursive Match accepted'
access_root_preflight >"$work/output" 2>&1 && fail 'standalone root preflight accepted unmanaged recursive Match'
access_root_apply >"$work/output" 2>&1 && fail 'standalone root apply accepted unmanaged recursive Match'

fixture unsafe-pam
printf 'Auth sufficient pam_permit.so\n' >>"$PAM_SSHD"
access_profile_preflight alice key >"$work/output" 2>&1 && fail 'custom PAM bypass accepted'

fixture unscoped-pam-drift
apply alice password_totp
printf '@include common-session\n' >>"$PAM_SSHD"
access_profile_verify alice password_totp '' "$work/secrets/alice/totp" >"$work/output" 2>&1 && fail 'unexpected unscoped include verified'

fixture custom-password
printf 'auth sufficient pam_permit.so\n' >>"$PAM_COMMON_AUTH"
access_profile_preflight alice password_totp >"$work/output" 2>&1 && fail 'custom common-auth bypass accepted'

fixture drift
apply alice password_totp
printf 'auth sufficient pam_permit.so\n' >>"$(access_profile_pam alice)"
access_profile_preflight root key >"$work/output" 2>&1 && fail 'modified managed PAM helper accepted'

fixture unsafe-secret
chmod 644 "$work/secrets/alice/totp"
access_profile_apply alice key_totp "$work/keys/alice" "$work/secrets/alice/totp" >"$work/output" 2>&1 && fail 'public TOTP secret accepted'
[[ ! -e $ACCESS_PROFILES_STATE && ! -e $PAM_ACCESS_LEGACY ]] || fail 'secret rejection mutated authentication'

echo 'PASS access-profiles'
