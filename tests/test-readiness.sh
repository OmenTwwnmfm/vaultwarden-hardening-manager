#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null VH_READY_DIR="$test_dir"
source scripts/vh-common.sh
fail() { printf 'FAIL readiness: %s\n' "$*" >&2; exit 1; }
mkdir "$test_dir/bin"
cat >"$test_dir/bin/fail2ban-client" <<'SH'
#!/usr/bin/env bash
if [[ -e $VH_READY_DIR/hang ]]; then exec sleep 30; fi
if [[ -e $VH_READY_DIR/attempt ]]; then exit 0; fi
touch "$VH_READY_DIR/attempt"
exit 1
SH
cat >"$test_dir/bin/ss" <<'SH'
#!/usr/bin/env bash
[[ ! -e $VH_READY_DIR/hang ]] || exec sleep 30
printf 'LISTEN fixture\n'
SH
chmod 755 "$test_dir/bin/ss" "$test_dir/bin/fail2ban-client"
export PATH="$test_dir/bin:$PATH"
started=${EPOCHREALTIME/./}
f2b_wait_ready || fail 'ready jail rejected'
(( ${EPOCHREALTIME/./} - started < 1500000 )) || fail 'fixed two-second wait retained'
panel_wait_port 8443 || fail 'listening port rejected'
touch "$test_dir/hang"
started=${EPOCHREALTIME/./}
f2b_wait_ready && fail 'hanging jail accepted'
(( ${EPOCHREALTIME/./} - started < 3000000 )) || fail 'jail polling exceeded deadline'
started=$SECONDS
panel_wait_port 8443 1 && fail 'hanging listener accepted'
((SECONDS - started < 3)) || fail 'listener polling exceeded deadline'
echo 'PASS readiness'
