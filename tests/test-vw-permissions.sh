#!/usr/bin/env bash
# 数据权限预检和回滚只操作经验证的 Vaultwarden 直接敏感项。
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
chmod 700 "$T"
export VH_STATE="$T/state" VH_LOG=/dev/null
source scripts/vh-common.sh

VW_DATA_DIR="$T/vw-data" VW_CONTAINER=vhm-test-vw
fail() { echo "FAIL $*"; exit 1; }
expect_mode() { [[ $(stat -c %a -- "$1") == "$2" ]] || fail "$1 的模式不是 $2"; }
# 模拟通过 Docker /proc 核验得到的宿主机 UID 与目录身份。
vw_permissions_runtime_identity() {
  printf '[%s,%s,%s]\n' "$(id -u)" "$(stat -c %d -- "$VW_DATA_DIR")" "$(stat -c %i -- "$VW_DATA_DIR")"
}
reject() {
  local record=$1
  mkdir -m 700 -- "$record"
  if vw_permissions_apply "$record" >/dev/null 2>&1; then fail "未拒绝 $record"; fi
  [[ ! -e $record/permissions.json ]] || fail "预检失败后写入了权限记录"
}
mkdir -m 775 "$VW_DATA_DIR"
mkdir -m 775 "$VW_DATA_DIR/attachments" "$VW_DATA_DIR/sends"
printf db >"$VW_DATA_DIR/db.sqlite3"
printf config >"$VW_DATA_DIR/config.json"
printf key >"$VW_DATA_DIR/rsa_key.pem"
printf unrelated >"$VW_DATA_DIR/unrelated.txt"
touch "$VW_DATA_DIR/db.sqlite3-wal" "$VW_DATA_DIR/db.sqlite3-shm" "$VW_DATA_DIR/rsa_key-unrelated"
chmod 664 "$VW_DATA_DIR"/{db.sqlite3,config.json,rsa_key.pem,db.sqlite3-wal,db.sqlite3-shm,rsa_key-unrelated}
chmod 644 "$VW_DATA_DIR/unrelated.txt"
mkdir -m 700 "$T/change"
vw_permissions_preflight >/dev/null || fail "预检失败"
expect_mode "$VW_DATA_DIR" 775
vw_permissions_apply "$T/change" >/dev/null || fail "权限收紧失败"
expect_mode "$T/change/permissions.json" 600
expect_mode "$VW_DATA_DIR" 700
for name in attachments sends; do expect_mode "$VW_DATA_DIR/$name" 700; done
for name in db.sqlite3 config.json rsa_key.pem; do expect_mode "$VW_DATA_DIR/$name" 600; done
for name in db.sqlite3-wal db.sqlite3-shm rsa_key-unrelated; do expect_mode "$VW_DATA_DIR/$name" 664; done
expect_mode "$VW_DATA_DIR/unrelated.txt" 644
preflight_rc=0
vw_permissions_preflight >/dev/null || preflight_rc=$?
[[ $preflight_rc == 3 ]] || fail "权限无变化时应返回 3"
vw_permissions_restore "$T/change" guard || fail "权限记录 guard 不匹配"
expect_mode "$VW_DATA_DIR" 700
mkdir "$T/other"
if VW_DATA_DIR="$T/other" vw_permissions_restore "$T/change" guard >/dev/null 2>&1; then fail "不同数据目录通过 guard"; fi

chmod 640 "$VW_DATA_DIR/config.json"
if vw_permissions_restore "$T/change" >/dev/null 2>&1; then fail "覆盖了随后手工调整的模式"; fi
expect_mode "$VW_DATA_DIR" 700
expect_mode "$VW_DATA_DIR/config.json" 640
chmod 600 "$VW_DATA_DIR/config.json"
chmod 664 "$VW_DATA_DIR/db.sqlite3" # 已恢复一部分的权限记录可以重试。
rm -- "$VW_DATA_DIR/db.sqlite3-wal" "$VW_DATA_DIR/db.sqlite3-shm"
vw_permissions_restore "$T/change" >/dev/null || fail "原权限恢复失败"
expect_mode "$VW_DATA_DIR" 775
expect_mode "$VW_DATA_DIR/attachments" 775
expect_mode "$VW_DATA_DIR/db.sqlite3" 664
expect_mode "$VW_DATA_DIR/config.json" 664

VW_DATA_DIR=/ reject "$T/root-change"
VW_DATA_DIR=// reject "$T/double-slash-root"
chmod 775 "$T/other"
VW_DATA_DIR="$T/other" reject "$T/wrong-dir"
expect_mode "$T/other" 775

outside="$T/outside-key"
printf secret >"$outside"
chmod 664 "$outside"
name="$VW_DATA_DIR/rsa_key.der"
ln -s "$outside" "$name"
reject "$T/symlink-change"
rm -- "$name"
ln -s "$T/missing" "$name"
reject "$T/broken-symlink-change"
rm -- "$name"
ln "$outside" "$name"
reject "$T/hardlink-change"
rm -- "$name"
mkfifo "$name"
reject "$T/fifo-change"
expect_mode "$outside" 664
expect_mode "$VW_DATA_DIR" 775
expect_mode "$VW_DATA_DIR/db.sqlite3" 664
ln -s "$VW_DATA_DIR" "$T/link-dir"
VW_DATA_DIR="$T/link-dir" reject "$T/link-root-change"
echo "PASS vw-permissions"
