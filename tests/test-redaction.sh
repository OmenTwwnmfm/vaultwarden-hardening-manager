#!/usr/bin/env bash
# 断言 redact 屏蔽秘密值
set -Eeuo pipefail
cd "$(dirname "$0")/.." || exit 1
VH_LOG=/dev/null source scripts/vh-common.sh
fail=0
secret_a='supersecret123'
secret_b='hunter2pass'
key_b='SMTP_PASS'
key_b+='WORD'
short_value=$(printf 'fixture-bytes' | base64)
json_key='client_'
json_key+='secret'
hash='$argon2id$v=19$m=65540,t=3,p=4$abc$def'
samples=(
  "ADMIN_TOKEN=$secret_a"
  "$key_b=$secret_b"
  "x $hash"
  '{"nested":{"api_key":{"value":"supersecret123"},"password":"hunter2pass with spaces"}}'
  'https://alice:hunter2pass@vault.example.test/path'
  "API_KEY=\"$short_value\""
  "{\"$json_key\":\"$short_value\",\"items\":[{\"token\":\"$secret_a\"}]}"
)
for s in "${samples[@]}"; do
  out=$(redact "$s")
  if grep -Fq -e "$secret_a" -e "$secret_b" -e 'argon2id$v' -e "$short_value" <<<"$out"; then echo "FAIL: $out"; fail=1; fi
done
out=$(redact "{\"outer\":[{\"api_key\":\"$short_value\"}]}")
if [[ $out == *"$short_value"* ]]; then echo 'FAIL short base64 secret'; fail=1; fi
out=$(redact 'https://fixture-user:fixture-credential@example.test/path')
if [[ $out == *fixture-user* || $out == *fixture-credential* || $out != *example.test/path* ]]; then echo 'FAIL URL credentials'; fail=1; fi
url_value='fixture-user:fixture-part@fixture-tail'
out=$(redact "https://$url_value@example.test/path")
if [[ $out == *fixture-tail* || $out != *example.test/path* ]]; then echo 'FAIL URL credentials containing at sign'; fail=1; fi
((fail == 0)) && echo "PASS redaction"
exit $fail
