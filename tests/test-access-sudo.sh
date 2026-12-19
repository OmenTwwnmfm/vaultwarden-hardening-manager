#!/usr/bin/env bash
# 隔离验证普通管理员 sudo 的逐次密码 + TOTP、策略旁路拒绝与不自动扩权。
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export PAM_SUDO="$T/pam.d/sudo" PAM_SUDO_I="$T/pam.d/sudo-i" PAM_ACCESS_SUDO="$T/pam.d/vhm-access-sudo"
export PAM_COMMON_AUTH="$T/pam.d/common-auth" SUDOERS_MAIN="$T/sudoers" SUDOERS_DIR="$T/sudoers.d"
export SUDOERS_ACCESS="$T/sudoers.d/99-vhm-access" NSSWITCH_CONF="$T/nsswitch.conf" SUDO_CONF="$T/sudo.conf"
export ACCESS_PASSWD_FILE="$T/passwd"
# shellcheck source=scripts/lib/access-sudo.sh
source scripts/lib/access-sudo.sh
source scripts/lib/access-su-restrict.sh
fail=0
fixture_uid=$(command id -u)
log_err() { printf '%s\n' "$*" >&2; }
_access_sudo_owner_uid() { printf '%s\n' "$fixture_uid"; }
_access_sudo_modules() { return 0; }
getent() { [[ $1 == passwd ]] && awk -F: -v key="$2" '$1 == key || $3 == key' "$ACCESS_PASSWD_FILE"; }
passwd() {
  local status=${FIXTURE_PASSWORD_STATUS:-P}
  [[ $2 != root ]] || status=${FIXTURE_ROOT_PASSWORD_STATUS:-P}
  printf '%s %s 2026-11-28 0 99999 7 -1\n' "$2" "$status"
}
id() {
  if [[ $1 == -nG && $2 == admin ]]; then printf '%s\n' "${FIXTURE_GROUPS:-admin sudo}"; else command id "$@"; fi
}
sudo() {
  case "$*" in
    -V)
      if [[ ${fixture_alternatives:-0} == 1 && $(cat "$T/alternative-value") != /usr/bin/sudo.ws ]]; then
        printf 'sudo-rs 0.2.13\n'
      elif [[ -n ${FIXTURE_SUDO_VERSION:-} ]]; then
        printf '%s\n' "$FIXTURE_SUDO_VERSION"
      else
        printf "Sudo version 1.9.15p5\nSudoers path: %s\nAuthentication methods: '%s'\n" "$SUDOERS_MAIN" "${FIXTURE_AUTH_METHOD:-pam}"
      fi
      ;;
    '-n -l -U admin')
      [[ $LC_ALL == C ]] || return 1
      if [[ ${FIXTURE_SUDO_UNKNOWN:-0} == 1 ]]; then
        printf 'User admin-other may run the following commands on testhost:\n' >&2
      elif [[ ${FIXTURE_SUDO_PRESENT:-0} == 1 || -f $grant_rule ]]; then
        printf 'User admin may run the following commands on testhost:\n    (ALL : ALL) ALL\n'
      else
        # The exit status alone may report success for this denial.
        printf 'User admin is not allowed to run sudo on testhost.\n' >&2
      fi
      ;;
    '-n -l -U admin -u root -- /usr/bin/id') [[ ${FIXTURE_SUDO_VERIFY_FAIL:-0} == 0 && -f $grant_rule ]] ;;
    *) return 1 ;;
  esac
}
visudo() {
  printf '%s\n' "$*" >>"$T/visudo-calls"
  [[ ${FIXTURE_VISUDO_FAIL:-0} == 0 ]] || return 1
  [[ ${FIXTURE_VISUDO_FAIL_AFTER_WRITE:-0} != 1 || ! -f $SUDOERS_ACCESS ]] || return 1
  [[ ${FIXTURE_GRANT_SYNTAX_FAIL:-0} != 1 || $3 != "$SUDOERS_DIR"/.vhm-admin.* ]] || return 1
  [[ ${FIXTURE_GRANT_CONFIG_FAIL:-0} != 1 || $3 != "$SUDOERS_MAIN" || ! -f $grant_rule ]]
}
change_track() { printf '%s\n' "$1" >>"$T/tracked"; }
access_single_user() {
  [[ -n ${FIXTURE_SINGLE_USER:-} ]] || return 1
  printf '%s\n' "$FIXTURE_SINGLE_USER"
}
grant_rule="$SUDOERS_DIR/90-vhm-admin-admin"

reset_fixture() {
  rm -rf -- "$T/pam.d" "$SUDOERS_DIR" "$T/private" "$SUDOERS_MAIN" "$T/extra" "$T/link" "$T/visudo-calls" "$T/tracked" "$T/record"
  mkdir -p "$T/pam.d" "$SUDOERS_DIR" "$T/private/admin" || exit 1
  chmod 700 "$T/private" "$T/private/admin" || exit 1
  printf 'admin:x:1000:1000:Administrator:/home/admin:/bin/bash\n' >"$ACCESS_PASSWD_FILE"
  printf 'root:x:0:0:root:/root:/bin/bash\n' >>"$ACCESS_PASSWD_FILE"
  PAM_SU="$T/pam.d/su" PAM_SU_L="$T/pam.d/su-l"
  printf 'auth sufficient pam_rootok.so\n@include common-auth\n@include common-account\n' >"$PAM_SU"
  printf 'auth include su\naccount include su\nsession include su\n' >"$PAM_SU_L"
  printf 'passwd: files\ngroup: files\nsudoers: files\n' >"$NSSWITCH_CONF"
  printf '# default sudo plugins\n' >"$SUDO_CONF"
  cat >"$PAM_COMMON_AUTH" <<'EOF'
# Debian/Ubuntu common-auth
auth [success=1 default=ignore] pam_unix.so nullok
auth requisite pam_deny.so
auth required pam_permit.so
auth optional pam_cap.so
EOF
  cat >"$PAM_SUDO" <<'EOF'
#%PAM-1.0
session required pam_limits.so
@include common-auth
@include common-account
@include common-session-noninteractive
EOF
  cat >"$PAM_SUDO_I" <<'EOF'
#%PAM-1.0
auth include sudo
account include sudo
session include sudo
EOF
  printf 'account required pam_unix.so\n' >"$T/pam.d/common-account"
  printf 'session required pam_unix.so\n' >"$T/pam.d/common-session-noninteractive"
  printf 'Defaults env_reset\nDefaults mail_badpass\nDefaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\nDefaults use_pty\nroot ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n@includedir %s\n' "$SUDOERS_DIR" >"$SUDOERS_MAIN"
  chmod 440 "$SUDOERS_MAIN"
  python3 - <<'PY' >"$T/private/admin/totp"
import base64
import secrets

print(base64.b32encode(secrets.token_bytes(20)).decode('ascii'))
print('" TOTP_AUTH')
PY
  chmod 600 "$T/private/admin/totp"
  unset FIXTURE_PASSWORD_STATUS FIXTURE_GROUPS FIXTURE_AUTH_METHOD FIXTURE_VISUDO_FAIL FIXTURE_VISUDO_FAIL_AFTER_WRITE
  unset FIXTURE_SUDO_VERSION FIXTURE_SUDO_PRESENT FIXTURE_SUDO_UNKNOWN FIXTURE_SUDO_VERIFY_FAIL FIXTURE_GRANT_SYNTAX_FAIL FIXTURE_GRANT_CONFIG_FAIL
  unset FIXTURE_SINGLE_USER FIXTURE_ROOT_PASSWORD_STATUS
}

expect_refused() {
  local label=$1
  if access_sudo_preflight admin >"$T/output" 2>&1; then echo "FAIL $label"; fail=1; fi
  [[ ! -e $PAM_ACCESS_SUDO && ! -e $SUDOERS_ACCESS ]] || { echo "FAIL 预检拒绝时写入了配置"; fail=1; }
}

reset_fixture
access_sudo_preflight admin >"$T/output" 2>&1 || { echo "FAIL 标准本地管理员预检失败"; cat "$T/output"; fail=1; }
[[ ! -e $PAM_ACCESS_SUDO && ! -e $SUDOERS_ACCESS ]] || { echo "FAIL 只读预检创建了配置"; fail=1; }
access_sudo_track || exit 1
[[ $(wc -l <"$T/tracked") == 4 ]] || { echo "FAIL 未记录完整 sudo 配置"; fail=1; }
for path in "$PAM_SUDO" "$PAM_SUDO_I" "$PAM_ACCESS_SUDO" "$SUDOERS_ACCESS"; do
  grep -Fxq "$path" "$T/tracked" || { echo "FAIL 缺少备份路径：$path"; fail=1; }
done
cp "$SUDOERS_MAIN" "$T/sudoers-before"
cp "$PAM_COMMON_AUTH" "$T/common-auth-before"
access_sudo_apply admin "$T/private/admin/totp" >"$T/output" 2>&1 || { echo "FAIL sudo 策略应用失败"; cat "$T/output"; fail=1; }
grep -Fxq 'auth substack common-auth' "$PAM_ACCESS_SUDO" || { echo "FAIL 未将密码放在受限子栈内"; fail=1; }
grep -Fxq 'auth [success=1 auth_err=ignore ignore=ignore default=die] pam_succeed_if.so user != admin' "$PAM_ACCESS_SUDO" || { echo "FAIL 没有保持其他账号的密码认证与凭据阶段，或匹配错误未拒绝"; fail=1; }
grep -Fxq "auth required pam_google_authenticator.so user=root secret=$T/private/admin/totp" "$PAM_ACCESS_SUDO" || { echo "FAIL TOTP 没有使用 root 集中密钥"; fail=1; }
for path in "$PAM_SUDO" "$PAM_SUDO_I"; do
  grep -Fxq 'auth substack vhm-access-sudo' "$path" || { echo "FAIL sudo 或 sudo-i 没有进入认证子栈"; fail=1; }
done
grep -Fxq 'account include common-account' "$PAM_SUDO" || { echo "FAIL 未限定 common-account 的类型"; fail=1; }
grep -Fq 'authenticate, !rootpw, !targetpw, !runaspw, timestamp_timeout=0' "$SUDOERS_ACCESS" || { echo "FAIL 没有关闭认证缓存或强制当前账号密码"; fail=1; }
grep -Fq 'pam_service="sudo", pam_login_service="sudo-i", listpw=always, verifypw=always' "$SUDOERS_ACCESS" || { echo "FAIL 没有限定 PAM 服务和验证行为"; fail=1; }
grep -Eq '^admin[[:space:]].*ALL' "$SUDOERS_ACCESS" && { echo "FAIL 不应自动添加 ALL 授权"; fail=1; }
grep -Eq 'nullok|no_strict_owner|forward_pass' "$PAM_ACCESS_SUDO" && { echo "FAIL 托管 TOTP 存在旁路选项"; fail=1; }
[[ $(stat -c '%a' "$SUDOERS_ACCESS") == 440 ]] || { echo "FAIL sudoers 权限错误"; fail=1; }
cmp -s "$SUDOERS_MAIN" "$T/sudoers-before" && cmp -s "$PAM_COMMON_AUTH" "$T/common-auth-before" || { echo "FAIL 改写了原授权或全局密码栈"; fail=1; }
[[ $(wc -l <"$T/visudo-calls") -ge 3 ]] || { echo "FAIL 未检查完整 sudoers"; fail=1; }
access_sudo_apply admin "$T/private/admin/totp" >"$T/output" 2>&1 || { echo "FAIL 重复应用不幂等"; cat "$T/output"; fail=1; }
access_sudo_verify admin "$T/private/admin/totp" >"$T/output" 2>&1 || { echo "FAIL 无法只读确认已生效的托管策略"; cat "$T/output"; fail=1; }
cp "$PAM_SUDO_I" "$T/sudo-i-before"
printf '@include common-auth\n@include common-account\n@include common-session\n' >"$PAM_SUDO_I"
access_sudo_verify admin "$T/private/admin/totp" >"$T/output" 2>&1 && { echo "FAIL 只读校验没有发现 sudo-i 改回密码认证"; fail=1; }
mv -f "$T/sudo-i-before" "$PAM_SUDO_I"
access_sudo_verify admin "$T/private/admin/totp-other" >"$T/output" 2>&1 && { echo "FAIL 接受了与托管策略不匹配的密钥"; fail=1; }

reset_fixture
rm -f "$PAM_SUDO_I"
access_sudo_apply admin "$T/private/admin/totp" >"$T/output" 2>&1 || { echo "FAIL sudo-i 缺失时没有建立认证入口"; cat "$T/output"; fail=1; }
grep -Fxq 'auth substack vhm-access-sudo' "$PAM_SUDO_I" || { echo "FAIL sudo-i fallback 没有显式认证"; fail=1; }

for rule in 'admin ALL=(ALL) NOPASSWD: ALL' 'Defaults !authenticate' 'Defaults exempt_group=sudo' \
  'Defaults rootpw' 'Defaults timestamp_timeout=5' 'Defaults pam_service=other' 'Defaults pam_login_service=other' \
  'Defaults listpw=never' 'Defaults verifypw=never' 'Defaults:admin timestamp_timeout=0' \
  'Cmnd_Alias SOME = /usr/bin/id' 'admin ALL=(ALL) PASSWD: /usr/bin/id' 'admin ALL=(ALL) !/usr/bin/id'; do
  reset_fixture
  printf '%s\n' "$rule" >"$SUDOERS_DIR/10-custom"
  expect_refused "允许了无法证明安全的策略：$rule"
done

reset_fixture
FIXTURE_GROUPS='admin'
expect_refused '自动给非管理员扩权'
printf 'admin ALL=(ALL) PASSWD: ALL\n' >"$SUDOERS_DIR/20-admin"
access_sudo_preflight admin >"$T/output" 2>&1 || { echo "FAIL 显式的用户 PASSWD:ALL 授权未通过"; cat "$T/output"; fail=1; }

for config in 'sudoers: files sss' 'sudoers: ldap'; do
  reset_fixture
  printf '%s\n' "$config" >>"$NSSWITCH_CONF"
  expect_refused "允许了外部策略源：$config"
done
reset_fixture
printf 'Plugin custom_policy other.so\n' >"$SUDO_CONF"
expect_refused '允许了自定义策略插件'
reset_fixture
printf 'auth sufficient pam_permit.so\n' >>"$PAM_SUDO"
expect_refused '允许了 sudo PAM 认证旁路'
reset_fixture
printf 'auth sufficient pam_permit.so\n' >>"$PAM_COMMON_AUTH"
expect_refused '允许了自定义 common-auth 密码旁路'
reset_fixture
printf 'auth sufficient pam_permit.so\n' >>"$PAM_SUDO_I"
expect_refused '允许了 sudo-i PAM 认证旁路'
reset_fixture
printf 'admin ALL=(ALL) NOPASSWD: ALL\n' >"$T/extra"
printf '@include %s\n' "$T/extra" >"$SUDOERS_DIR/10-nested"
expect_refused '没有审核递归 include'
reset_fixture
printf '@include %s\n' "$SUDOERS_MAIN" >"$SUDOERS_DIR/10-cycle"
expect_refused '允许了 include 循环'
reset_fixture
printf 'admin ALL=(ALL) NOPASSWD: \\\nALL\n' >"$SUDOERS_DIR/10-continuation"
expect_refused '续行隐藏了 NOPASSWD'
reset_fixture
printf '# comment \\\nadmin ALL=(ALL) NOPASSWD: ALL\n' >"$SUDOERS_DIR/10-comment-continuation"
expect_refused '注释续行隐藏了活动授权规则'
reset_fixture
FIXTURE_PASSWORD_STATUS=L
expect_refused '接受了锁定密码'
reset_fixture
FIXTURE_PASSWORD_STATUS=NP
expect_refused '接受了空密码'
reset_fixture
FIXTURE_AUTH_METHOD=passwd
expect_refused '接受了未使用 PAM 的 sudo'
reset_fixture
FIXTURE_SUDO_VERSION=$'Sudo version 1.9.15p5\nAuthentication methods: \'pam\''
expect_refused '接受了无法确认 sudoers 路径的 sudo'
reset_fixture
FIXTURE_VISUDO_FAIL=1
expect_refused '忽略了现有 sudoers 语法错误'

for invalid in public executable link hardlink parent traversal; do
  reset_fixture
  secret="$T/private/admin/totp"
  case $invalid in
    public) chmod 644 "$secret" ;;
    executable) chmod 700 "$secret" ;;
    link) ln -s "$secret" "$T/link"; secret="$T/link" ;;
    hardlink) ln "$secret" "$T/link" ;;
    parent) chmod 755 "$T/private/admin" ;;
    traversal) secret="$T/private/admin/../admin/totp" ;;
  esac
  access_sudo_apply admin "$secret" >"$T/output" 2>&1 && { echo "FAIL 接受了不安全的集中密钥：$invalid"; fail=1; }
  [[ ! -e $PAM_ACCESS_SUDO && ! -e $SUDOERS_ACCESS ]] || { echo "FAIL 密钥拒绝前写入了配置"; fail=1; }
done
reset_fixture
FIXTURE_VISUDO_FAIL_AFTER_WRITE=1
access_sudo_apply admin "$T/private/admin/totp" >"$T/output" 2>&1 && { echo "FAIL 忽略了修改后完整 sudoers 验证错误"; fail=1; }

# 使用真实确认提示和策略解析器，模拟 sudo 与变更记录的系统操作。
for sudo_mode in root_totp user_password; do
  reset_fixture
  cp "$PAM_SUDO" "$T/pam-before-mode"
  access_sudo_apply admin "$T/private/admin/totp" "$sudo_mode" >"$T/output" 2>&1 || { echo "FAIL $sudo_mode apply"; cat "$T/output"; fail=1; }
  access_sudo_verify admin "$T/private/admin/totp" "$sudo_mode" >"$T/output" 2>&1 || { echo "FAIL $sudo_mode verify"; fail=1; }
  if [[ $sudo_mode == root_totp ]]; then
    cmp -s "$PAM_SUDO" "$T/pam-before-mode" || { echo 'FAIL root mode changed global sudo auth'; fail=1; }
    grep -Fq 'authenticate, rootpw,' "$SUDOERS_ACCESS" &&
      grep -Fq 'pam_login_service="vhm-access-sudo"' "$SUDOERS_ACCESS" &&
      grep -Fxq 'auth requisite pam_succeed_if.so user = root' "$PAM_ACCESS_SUDO" &&
      grep -Fq 'use_uid uid = 0' "$PAM_SU" || { echo 'FAIL root mode separation or su restriction'; fail=1; }
  else
    grep -Fq '!rootpw' "$SUDOERS_ACCESS" && ! grep -Fq pam_google_authenticator "$PAM_ACCESS_SUDO" || { echo 'FAIL password-only policy'; fail=1; }
  fi
  chmod u+w "$SUDOERS_ACCESS" &&
    printf 'Defaults:admin timestamp_timeout=1\n' >>"$SUDOERS_ACCESS" &&
    chmod 440 "$SUDOERS_ACCESS" || exit 1
  access_sudo_verify admin "$T/private/admin/totp" "$sudo_mode" >"$T/output" 2>&1 && { echo "FAIL $sudo_mode accepted drift"; fail=1; }
done
reset_fixture
FIXTURE_ROOT_PASSWORD_STATUS=L
access_sudo_preflight admin root_totp readonly >"$T/output" 2>&1 && { echo 'FAIL root locked preflight'; fail=1; }
reset_fixture
FIXTURE_ROOT_PASSWORD_STATUS=NP
access_sudo_preflight admin root_totp readonly >"$T/output" 2>&1 && { echo 'FAIL root passwordless preflight'; fail=1; }
reset_fixture
printf 'auth sufficient pam_permit.so\n' >>"$T/pam.d/common-account"
access_sudo_preflight admin root_totp readonly >"$T/output" 2>&1 && { echo 'FAIL root mode unscoped PAM include'; fail=1; }
reset_fixture
sed -i '/^root:/d' "$ACCESS_PASSWD_FILE"
access_sudo_preflight admin root_totp readonly >"$T/output" 2>&1 && { echo 'FAIL missing root identity'; fail=1; }
reset_fixture
printf 'auth sufficient pam_permit.so\n' >>"$PAM_SU"
access_sudo_preflight admin root_totp readonly >"$T/output" 2>&1 && { echo 'FAIL custom su preflight'; fail=1; }
reset_fixture
access_sudo_apply admin "$T/private/admin/totp" root_totp >"$T/output" 2>&1 || { echo 'FAIL root drift fixture'; fail=1; }
sed -i '/use_uid uid = 0/d' "$PAM_SU_L"
access_sudo_verify admin "$T/private/admin/totp" root_totp >"$T/output" 2>&1 && { echo 'FAIL root su-l restriction drift'; fail=1; }

export VH_LOG=/dev/null C_B='' C_G='' C_R='' C_Y='' C_0='' VH_ASSUME_YES=1
# shellcheck source=scripts/lib/base.sh
source scripts/lib/base.sh
# shellcheck disable=SC2329
apt_install() { echo 'FAIL unexpected package installation' >&2; return 1; }
chown() { [[ $1 == root:root && $2 == "$SUDOERS_DIR"/.vhm-admin.* ]]; }
change_begin() { CHG_ID=grant-fixture; printf 'pending\n' >"$T/record"; }
change_status() { printf '%s\n' "$1" >"$T/record"; }
change_rollback() {
  [[ $1 == grant-fixture && $(cat "$T/tracked") == "$grant_rule" ]] || return 1
  rm -f -- "$grant_rule" && change_status rolled_back
}
reset_grant_fixture() { reset_fixture; FIXTURE_GROUPS='admin'; }
grant_call() { access_grant_sudo admin >"$T/output" 2>&1; }
assert_no_grant_write() {
  [[ ! -e $grant_rule && ! -e $T/tracked && ! -e $T/record ]] || { echo "FAIL $1 写入了授权或变更记录"; fail=1; }
}

reset_grant_fixture
FIXTURE_SINGLE_USER='admin'
grant_call <<<yes && { echo 'FAIL 给无 sudo 的唯一 SSH 用户添加了管理员授权'; fail=1; }
grep -Fq '此用户是无 sudo 的唯一 SSH 入口' "$T/output" || { echo 'FAIL 未说明唯一 SSH 用户的 sudo 授权冲突'; fail=1; }
assert_no_grant_write '唯一 SSH 用户方案'
[[ ! -e $T/visudo-calls ]] || { echo 'FAIL 唯一 SSH 用户授权拒绝后继续了 sudo 预检'; fail=1; }

reset_grant_fixture
FIXTURE_SUDO_VERSION='sudo-rs 0.2.14'
cp "$PAM_SUDO" "$T/rs-pam-before"
cp "$PAM_SUDO_I" "$T/rs-pam-i-before"
cp "$SUDOERS_MAIN" "$T/rs-sudoers-before"
_access_sudo_context admin readonly >"$T/output" 2>&1 && { echo 'FAIL sudo-rs readonly context'; fail=1; }
grep -Fq 'apply/verify 不切换系统 sudo' "$T/output" || { echo 'FAIL readonly guidance'; fail=1; }
assert_no_grant_write 'sudo-rs 只读拒绝'
access_sudo_apply admin "$T/private/admin/totp" >"$T/output" 2>&1 && { echo 'FAIL 在 sudo-rs 上继续了 TOTP 配置'; fail=1; }
grep -Fq '检测到 sudo-rs' "$T/output" || { echo 'FAIL TOTP 配置拒绝时未说明 sudo-rs'; fail=1; }
[[ ! -e $PAM_ACCESS_SUDO && ! -e $SUDOERS_ACCESS && ! -e $T/visudo-calls ]] &&
  cmp -s "$PAM_SUDO" "$T/rs-pam-before" && cmp -s "$PAM_SUDO_I" "$T/rs-pam-i-before" &&
  cmp -s "$SUDOERS_MAIN" "$T/rs-sudoers-before" || { echo 'FAIL sudo-rs 预检拒绝后仍继续核验或修改 sudo/PAM'; fail=1; }

reset_grant_fixture
grant_call <<<no || { echo 'FAIL 取消授权没有正常结束'; fail=1; }
grep -Fq '以 root 身份执行任意命令' "$T/output" || { echo 'FAIL 未解释授权等同完整管理权'; fail=1; }
assert_no_grant_write '手动取消'
grant_call </dev/null || { echo 'FAIL EOF 没有正常取消授权'; fail=1; }
assert_no_grant_write '未明确确认'

reset_grant_fixture
FIXTURE_SUDO_PRESENT=1
grant_call <<<yes || { echo 'FAIL 已授权用户未正常跳过'; fail=1; }
grep -Fq '已有 sudo 授权' "$T/output" || { echo 'FAIL 未解释现有授权'; fail=1; }
assert_no_grant_write '已有授权'

reset_grant_fixture
FIXTURE_SUDO_UNKNOWN=1
grant_call <<<yes && { echo 'FAIL 无法识别 sudo 输出时仍继续授权'; fail=1; }
grep -Fq '无法确认 admin 当前的 sudo 授权' "$T/output" || { echo 'FAIL 未解释 sudo 授权查询失败'; fail=1; }
grep -Fq 'admin-other' "$T/output" && { echo 'FAIL 输出了未识别的 sudo 响应'; fail=1; }
assert_no_grant_write '授权查询异常'

reset_grant_fixture
printf 'admin ALL=(ALL:ALL) NOPASSWD: ALL\n' >"$SUDOERS_DIR/custom-admin"
grant_call <<<yes && { echo 'FAIL 免密策略允许叠加授权'; fail=1; }
assert_no_grant_write '免密策略'
reset_grant_fixture
printf 'auth sufficient pam_permit.so\n' >>"$T/pam.d/common-account"
grant_call <<<yes && { echo 'FAIL 拒绝检查账户 include 中的认证旁路'; fail=1; }
assert_no_grant_write '自定义 PAM'

reset_grant_fixture
FIXTURE_GRANT_SYNTAX_FAIL=1
grant_call <<<yes && { echo 'FAIL 候选 visudo 错误时未拒绝'; fail=1; }
assert_no_grant_write '候选语法错误'
for failure in config effective; do
  reset_grant_fixture
  if [[ $failure == config ]]; then FIXTURE_GRANT_CONFIG_FAIL=1; else FIXTURE_SUDO_VERIFY_FAIL=1; fi
  grant_call <<<yes && { echo "FAIL $failure 核验失败仍报告成功"; fail=1; }
  [[ ! -e $grant_rule && $(cat "$T/record") == rolled_back ]] || { echo "FAIL $failure 核验失败未回滚"; fail=1; }
done

reset_grant_fixture
FIXTURE_SINGLE_USER=otheruser
cp "$PAM_SUDO" "$T/grant-pam-before"
cp "$PAM_SUDO_I" "$T/grant-pam-i-before"
cp "$SUDOERS_MAIN" "$T/grant-sudoers-before"
grant_call <<<yes || { echo 'FAIL 明确确认后未能授予 sudo'; cat "$T/output"; fail=1; }
grep -Fxq 'admin ALL=(ALL:ALL) PASSWD: ALL' "$grant_rule" || { echo 'FAIL 授权规则不是账户密码保护的完整权限'; fail=1; }
[[ $(stat -c '%a' "$grant_rule") == 440 && $(cat "$T/tracked") == "$grant_rule" && $(cat "$T/record") == applied ]] || {
  echo 'FAIL 未用独立 0440 文件记录授予权限'; fail=1;
}
[[ ! -e $SUDOERS_ACCESS && ! -e $PAM_ACCESS_SUDO ]] && cmp -s "$PAM_SUDO" "$T/grant-pam-before" &&
  cmp -s "$PAM_SUDO_I" "$T/grant-pam-i-before" && cmp -s "$SUDOERS_MAIN" "$T/grant-sudoers-before" || {
  echo 'FAIL 显式授权改动了其他用户策略或 PAM'; fail=1;
}
access_sudo_preflight admin >"$T/output" 2>&1 || { echo 'FAIL 新授权不能用于已有的 TOTP 迁移'; cat "$T/output"; fail=1; }

source scripts/lib/access-sudo-alternative.sh
export VH_CHANGES="$T/changes"
fixture_alternatives=1
_access_sudo_classic_available() { [[ -f $T/classic-installed ]]; }
update-alternatives() {
  printf '%s\n' "$*" >>"$T/alternatives-calls"
  case $1 in
    --query)
      printf 'Value: %s\nAlternative: /usr/lib/cargo/bin/sudo\n' "$(cat "$T/alternative-value")"
      [[ ! -f $T/classic-installed ]] || printf 'Alternative: /usr/bin/sudo.ws\n'
      return 0 ;;
    --set)
      [[ $2 == sudo && ( $3 == /usr/bin/sudo.ws || $3 == /usr/lib/cargo/bin/sudo ) ]] || return 1
      [[ $3 != /usr/bin/sudo.ws || $alternative_set_failure == 0 ]] || return 1
      printf '%s\n' "$3" >"$T/alternative-value" ;;
    *) return 1 ;;
  esac
}
apt_install() {
  [[ $* == sudo ]] || return 1
  printf 'apt sudo\n' >>"$T/alternatives-calls"
  : >"$T/classic-installed"
}
change_begin() {
  if [[ ${2:-} == sudo-alternative ]]; then CHG_ID=20261218-120000-1; else CHG_ID=20261218-120001-1; fi
  CHG_DIR="$VH_CHANGES/$CHG_ID"
  mkdir -p "$CHG_DIR" || return 1
  change_status pending
}
change_status() { printf '%s\n' "$1" >"$CHG_DIR/status"; }
change_rollback() {
  local record="$VH_CHANGES/$1"
  if [[ -f $record/sudo-alternative.prev ]]; then
    if access_sudo_alternative_restore "$record"; then
      printf 'rolled_back\n' >"$record/status"
    else
      printf 'rollback_failed\n' >"$record/status"
      return 1
    fi
  else
    rm -f -- "$grant_rule" && printf 'rolled_back\n' >"$record/status"
  fi
}
for scenario in installed package refused eof set-failure; do
  reset_grant_fixture
  rm -rf -- "$VH_CHANGES"
  rm -f -- "$T/classic-installed" "$T/alternatives-calls"
  mkdir -p "$VH_CHANGES"
  printf '/usr/lib/cargo/bin/sudo\n' >"$T/alternative-value"
  [[ $scenario == package ]] || : >"$T/classic-installed"
  alternative_set_failure=0
  [[ $scenario != set-failure ]] || alternative_set_failure=1
  cp "$PAM_SUDO" "$T/switch-pam-before"
  cp --remove-destination "$SUDOERS_MAIN" "$T/switch-sudoers-before" || exit 1
  result=0
  case $scenario in
    installed) grant_call <<<$'yes\nyes' || result=$? ;;
    package) grant_call <<<$'yes\nyes\nyes' || result=$? ;;
    refused) grant_call <<<no || result=$? ;;
    eof) grant_call </dev/null || result=$? ;;
    set-failure) grant_call <<<yes || result=$? ;;
  esac
  if [[ $scenario == installed || $scenario == package ]]; then
    [[ $result == 0 && -f $grant_rule && $(cat "$T/alternative-value") == /usr/bin/sudo.ws &&
      $(cat "$VH_CHANGES/20261218-120000-1/status") == applied &&
      $(cat "$VH_CHANGES/20261218-120001-1/status") == applied ]] || { echo "FAIL $scenario switch-to-grant transaction"; cat "$T/output"; fail=1; }
    [[ $scenario != package ]] || grep -Fxq 'apt sudo' "$T/alternatives-calls" || { echo 'FAIL package-to-grant omitted apt'; fail=1; }
  else
    [[ $result != 0 && ! -e $grant_rule && $(cat "$T/alternative-value") == /usr/lib/cargo/bin/sudo ]] || { echo "FAIL $scenario reached authorization"; fail=1; }
  fi
  cmp -s "$PAM_SUDO" "$T/switch-pam-before" && cmp -s "$SUDOERS_MAIN" "$T/switch-sudoers-before" &&
    [[ ! -e $PAM_ACCESS_SUDO && ! -e $SUDOERS_ACCESS ]] || { echo "FAIL $scenario switch/grant changed authentication"; fail=1; }
done

((fail == 0)) && echo 'PASS access-sudo'
exit "$fail"
