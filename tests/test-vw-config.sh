#!/usr/bin/env bash
# 断言 config.json 写入：保留其他键、更新/删除、权限 600、损坏文件不覆盖；有效值优先级与后台状态判定
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_STATE="$T/state" VH_LOG=/dev/null
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
fail=0
VW_DATA_DIR=$T VW_CONTAINER=none-vhm-test
# shellcheck disable=SC2329
docker() { return 1; } # 无容器：环境变量为空
printf '{"domain": "https://v.example.com", "signups_allowed": true, "sends_allowed": true}\n' >"$T/config.json"
printf 'signups_allowed\tfalse\nsends_allowed\t__DELETE__\nadmin_token\t""\n' | vw_config_write || { echo "FAIL 写入失败"; fail=1; }
[[ $(vw_cfg domain) == https://v.example.com ]] || { echo "FAIL 其他键丢失"; fail=1; }
[[ $(vw_eff signups_allowed SIGNUPS_ALLOWED true) == false ]] || { echo "FAIL 未更新"; fail=1; }
vw_cfg_has sends_allowed && { echo "FAIL 未删除"; fail=1; }
vw_cfg_has admin_token || { echo "FAIL 空串键未写入"; fail=1; }
[[ $(vw_admin_state) == off ]] || { echo "FAIL 空令牌应为 off"; fail=1; }
[[ $(stat -c %a "$T/config.json") == 600 ]] || { echo "FAIL 权限不是 600"; fail=1; }
printf 'admin_token\t"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"\n' | vw_config_write
[[ $(vw_admin_state) == argon2 ]] || { echo "FAIL 未识别 argon2"; fail=1; }
printf 'disable_admin_token\ttrue\n' | vw_config_write
[[ $(vw_admin_state) == notoken ]] || { echo "FAIL 未识别免令牌"; fail=1; }
[[ $(vw_eff sends_allowed SENDS_ALLOWED true) == true ]] || { echo "FAIL 默认值错误"; fail=1; }
vw_env() {
  case $1 in
    ORG_CREATION_USERS) echo none ;;
    DOMAIN) echo 'https://vault.example.com/CaseSensitive' ;;
  esac
}
[[ $(vw_eff org_creation_users ORG_CREATION_USERS '') == none ]] || { echo "FAIL 缺少配置键时未读取环境变量"; fail=1; }
printf 'org_creation_users\t""\n' | vw_config_write || { echo "FAIL 空值写入失败"; fail=1; }
[[ -z $(vw_eff org_creation_users ORG_CREATION_USERS '') ]] || { echo "FAIL 空配置值未覆盖环境变量"; fail=1; }
[[ $(vw_src org_creation_users ORG_CREATION_USERS) == config.json ]] || { echo "FAIL 空配置值的来源错误"; fail=1; }

# DOMAIN menu helpers validate public HTTPS URLs and use the shared backup/
# rollback path. Mock vw_apply here so this remains an offline unit test.
last_vw_desc="" last_vw_updates="" vw_apply_calls=0
vw_apply() { last_vw_desc=$1; last_vw_updates=$2; vw_apply_calls=$((vw_apply_calls + 1)); }
vw_domain_set 'https://vault.example.com/bitwarden' || { echo "FAIL 合法 DOMAIN 被拒绝"; fail=1; }
[[ $last_vw_desc == '设置 Vaultwarden DOMAIN' && $vw_apply_calls == 1 ]] || { echo "FAIL DOMAIN 未走共享应用流程"; fail=1; }
[[ $(cut -f1 <<<"$last_vw_updates") == domain ]] || { echo "FAIL DOMAIN 配置键错误"; fail=1; }
json_value=${last_vw_updates#*$'\t'}
[[ $(python3 -c 'import json,sys; print(json.loads(sys.argv[1]))' "$json_value") == 'https://vault.example.com/bitwarden' ]] || { echo "FAIL DOMAIN JSON 编码错误"; fail=1; }
vw_domain_validate 'https://[2001:db8::1]:8443/vw' || { echo "FAIL 合法 IPv6 DOMAIN 被拒绝"; fail=1; }
for invalid in 'http://vault.example.com' 'https://user@vault.example.com' 'https://vault.example.com/?x=1' 'https://bad host.example' \
  'https://example.com..' 'https://vault.example.com/#' 'https://vault.example.com:/' 'https://vault.example.com\path' $'https://vault.example.com/\x1b'; do
  if vw_domain_set "$invalid" >/dev/null 2>&1; then echo "FAIL 接受了无效 DOMAIN：$invalid"; fail=1; fi
  [[ $(vw_domain_display "$invalid") == '不是有效的 HTTPS 地址' ]] || { echo "FAIL 状态界面显示旧的无效 DOMAIN"; fail=1; }
done
[[ $vw_apply_calls == 1 ]] || { echo "FAIL 无效 DOMAIN 仍触发了配置修改"; fail=1; }
vw_domain_reset || { echo "FAIL DOMAIN 恢复未走共享应用流程"; fail=1; }
[[ $last_vw_desc == '移除 DOMAIN 的 config.json 覆盖' && $last_vw_updates == $'domain\t__DELETE__' ]] || { echo "FAIL DOMAIN 恢复没有删除覆盖项"; fail=1; }
printf '%s\n' "$last_vw_updates" | vw_config_write
[[ $(vw_eff domain DOMAIN '') == 'https://vault.example.com/CaseSensitive' ]] || { echo "FAIL 恢复环境变量时改变了 URL 路径的大小写"; fail=1; }
printf '{broken' >"$T/config.json"
printf 'signups_allowed\tfalse\n' | vw_config_write 2>/dev/null && { echo "FAIL 覆盖了损坏的 config.json"; fail=1; }
[[ $(cat "$T/config.json") == '{broken' ]] || { echo "FAIL 损坏文件被修改"; fail=1; }
mv -- "$T/config.json" "$T/outside-config.json"
ln -s "$T/outside-config.json" "$T/config.json"
printf 'domain\t"https://vault.example.com"\n' | vw_config_write 2>/dev/null && { echo "FAIL 修改了符号链接配置"; fail=1; }
[[ -L $T/config.json && $(<"$T/outside-config.json") == '{broken' ]] || { echo "FAIL 校验配置路径前发生了写入"; fail=1; }
((fail == 0)) && echo "PASS vw-config"
exit $fail
