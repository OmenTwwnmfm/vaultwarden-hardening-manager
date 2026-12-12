#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
source scripts/lib/base.sh
fail() { printf 'FAIL redact fast: %s\n' "$*" >&2; exit 1; }
samples=('已关闭' '正常，两个账户' '' $'普通文字\n\n' $' \t\n'
  ' true ' 'null' 'false' '1e2' '1.00' 'NaN' ' Infinity '
  '"Unicode 中文"' '[true, false]' '{ "number" : 1 }'
  'not json' $'已启用\nTOKEN=sample-value' 'https://user:sample@example.test/path'
  'ADMIN_TOKEN="sample-value"' '$argon2id$v=19$sample' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
for text in "${samples[@]}"; do
  redact "$text" >"$test_dir/fast"
  _redact_python "$text" >"$test_dir/reference"
  cmp -s "$test_dir/fast" "$test_dir/reference" || fail 'output changed'
done
python3() { fail 'ordinary status spawned Python'; }
redact $'正常的安全状态\n\n' >"$test_dir/fast"
printf '正常的安全状态\n' >"$test_dir/reference"
cmp -s "$test_dir/fast" "$test_dir/reference" || fail 'newline behavior changed'
echo 'PASS redaction-fast'
