#!/usr/bin/env bash
# Common prompt helpers keep invalid input in the current step and honor defaults.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
export VH_LOG=/dev/null
VH_DIR="$PWD/scripts"
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh

fail() { echo "FAIL $*" >&2; exit 1; }

choice=$(read_choice 'Choice: ' '0 1' <<'EOF'
0 1
1
EOF
) || fail 'valid choice after typo was not accepted'
[[ $choice == 1 ]] || fail 'read_choice returned the wrong value'

choice=$(read_default_choice 'Choice [0]: ' 0 '0 1' <<'EOF'
0 1

EOF
) || fail 'default choice after typo was not accepted'
[[ $choice == 0 ]] || fail 'read_default_choice did not preserve the default'

valid_retry_test() { [[ $1 =~ ^[1-9][0-9]?$ ]]; }
value=$(read_default_validated 'Retry count' 5 valid_retry_test 'invalid retry count' <<'EOF'
101
3
EOF
) || fail 'validated input did not accept a later valid value'
[[ $value == 3 ]] || fail 'read_default_validated returned the wrong value'

valid_port_test() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && ((10#$1 <= 65535)); }
value=''
read_validated 'Port' value valid_port_test 'invalid port' <<'EOF' || fail 'validated field did not accept a later valid value'
bad
443
EOF
[[ $value == 443 ]] || fail 'read_validated did not set the caller variable'

echo 'PASS input-retry'
