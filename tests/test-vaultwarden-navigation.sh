#!/usr/bin/env bash
# Console-only navigation must not apply a change twice or discard valid fields.
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export VH_STATE="$T/state" VH_CHANGES="$T/changes" VH_CONF="$T/vhm.conf" VH_LOG=/dev/null
export VH_MENU_MODE=1 VH_ASSUME_YES=0
# shellcheck source=scripts/vh-vaultwarden.sh
source scripts/vh-vaultwarden.sh

fail() { printf 'FAIL vaultwarden-navigation: %s\n' "$*" >&2; cat "$T/screen" >&2; exit 1; }
run_flow() {
  local expected=$1 rc=0
  shift
  "$@" >"$T/screen" 2>&1 || rc=$?
  [[ $rc == "$expected" ]] || fail "预期退出码 $expected，实际为 $rc：$*"
}
need_instance() { VW_CONTAINER=fixture; VW_DATA_DIR="$T/data"; }
# These stubs replace sourced helpers invoked indirectly by the menu functions;
# ShellCheck cannot see those call sites.
# shellcheck disable=SC2317,SC2329
vw_eff() { printf '%s\n' "${3:-}"; }
# shellcheck disable=SC2317,SC2329
vw_src() { echo config.json; }
# shellcheck disable=SC2317,SC2329
vw_admin_state() { echo off; }
# shellcheck disable=SC2317,SC2329
vw_apply() { printf '%s\n' "$1" >>"$T/applied"; }
# shellcheck disable=SC2317,SC2329
vw_domain_set() { printf '%s\n' "$1" >>"$T/domain"; }
# shellcheck disable=SC2317,SC2329
vw_domain_reset() { echo reset >>"$T/domain"; }

# Invalid choices, blank input, and declined confirmation stay in their own
# step. A completed write reopens the submenu and the following 0 exits it.
run_flow 90 menu_loop toggle_signups <<'EOF'
wrong

2
no

yes
0
EOF
[[ $(wc -l <"$T/applied") == 1 ]] || fail '注册开关被重复执行'
[[ $(grep -Fc '========== 开放注册 ==========' "$T/screen") == 2 ]] || fail '修改成功后未留在注册子菜单'

# DOMAIN and confirmation retries must retain the selected address.
run_flow 90 menu_loop domain_menu <<'EOF'
1
http://invalid.example

https://vault.example.test
no
yes
0
EOF
[[ $(<"$T/domain") == https://vault.example.test ]] || fail 'DOMAIN 重试未保留有效地址，或重复应用'
[[ $(grep -Fc '========== Vaultwarden DOMAIN ==========' "$T/screen") == 2 ]] || fail 'DOMAIN 成功后未留在子菜单'
rm -f -- "$T/domain"
run_flow 90 prompt_domain_set <<'EOF'
0
EOF
[[ ! -e $T/domain ]] || fail '输入 0 仍修改 DOMAIN'

# 0 from a nested DOMAIN menu returns directly to the top-level console.
run_flow 90 menu_loop options_menu <<'EOF'
8
0
EOF
[[ $(grep -Fc '========== 安全选项 ==========' "$T/screen") == 1 ]] || fail '嵌套菜单的 0 被吞掉'
[[ ! -e $T/domain ]] || fail '从嵌套菜单返回时执行了 DOMAIN 修改'

# A confirmation typo must not discard the first valid secret or repeat the
# resulting write. All input here is synthetic test data.
ensure_argon2() { :; }
argon2_hash() { cat >/dev/null; printf '%s\n' '$argon2id$fixture'; }
run_flow 90 menu_loop admin_menu <<'EOF'
1
2
short
test-backend-password
mismatch
test-backend-password
no
yes
0
EOF
[[ $(wc -l <"$T/applied") == 2 ]] || fail '后台密码确认重试失败或重复修改'
[[ $(grep -Fc '========== 后台 ADMIN ==========' "$T/screen") == 2 ]] || fail '后台修改后未留在子菜单'
[[ $(grep -Fc '两次输入不一致' "$T/screen") == 1 ]] || fail '密码确认填错后丢失了第一次的有效密码'
run_flow 91 prompt_domain_set </dev/null

# Record selection and deletion must propagate 0, including from the nested
# deletion menu, while blank input remains at the requested index.
# shellcheck source=scripts/vh-changes.sh
source scripts/vh-changes.sh list >/dev/null
fixture_id=20261201-000000-1
mkdir -p "$VH_CHANGES/$fixture_id"
printf 'ID=%s\nDESC=fixture\nHOOKS=\n' "$fixture_id" >"$VH_CHANGES/$fixture_id/meta"
printf 'applied\n' >"$VH_CHANGES/$fixture_id/status"
: >"$VH_CHANGES/$fixture_id/files.tsv"
load_list
change_rollback() { printf '%s\n' "$1" >>"$T/rollback"; }
run_flow 90 do_rollback <<'EOF'

wrong
1
no
0
EOF
[[ ! -e $T/rollback ]] || fail '回滚确认中按 0 仍修改了记录'
[[ $(grep -Fc '无效序号' "$T/screen") == 2 ]] || fail '回滚的空输入或错误输入没有留在序号步骤'
run_flow 90 menu <<'EOF'
2
1
bad

0
EOF
[[ -f $VH_CHANGES/$fixture_id/status ]] || fail '删除记录中按 0 仍删除了记录'

# Standalone CLI behavior remains compatible: empty DOMAIN or a non-yes
# confirmation cancels without turning navigation status into an error.
unset VH_MENU_MODE
run_flow 0 prompt_domain_set <<'EOF'

EOF
run_flow 0 prompt_domain_set <<'EOF'
https://vault.example.test
no
EOF
[[ ! -e $T/domain ]] || fail '非菜单的取消输入仍修改了 DOMAIN'
echo 'PASS vaultwarden-navigation'
