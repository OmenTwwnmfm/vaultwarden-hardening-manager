#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null
# shellcheck source=scripts/vh-common.sh
source scripts/vh-common.sh
fail() { echo "FAIL $*" >&2; exit 1; }
started=$SECONDS
status=0
vh_bounded 1 bash -c 'sleep 20' || status=$?
[[ $status == 124 && $((SECONDS - started)) -lt 10 ]] || fail 'external timeout not enforced'
export VH_TEST_TIMEOUT_LOG="$test_dir/calls"
mkdir "$test_dir/bin"
cat >"$test_dir/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ ${SYSTEMD_PAGER:-} == cat ]] || exit 1
printf 'Result=success\nExecMainStatus=0\n'
SH
chmod 755 "$test_dir/bin/systemctl"
export PATH="$test_dir/bin:$PATH"
unset -f docker systemctl 2>/dev/null || true
export SYSTEMD_PAGER=invalid-pager PAGER=invalid-pager
vh_systemctl show fixture >"$test_dir/systemctl-output" || fail 'systemctl pager not disabled'
output=$(cat "$test_dir/systemctl-output")
[[ $output == $'Result=success\nExecMainStatus=0' ]] || fail 'systemctl pager not disabled'
[[ $SYSTEMD_PAGER == invalid-pager ]] || fail 'systemctl pager override leaked'
cat >"$test_dir/bin/timeout" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$VH_TEST_TIMEOUT_LOG"
exit 124
SH
chmod 755 "$test_dir/bin/timeout"
hash -r
detect_instance >/dev/null 2>&1 && fail 'Docker failure ignored'
grep -Fq -- '--kill-after=5 30 docker ps' "$VH_TEST_TIMEOUT_LOG" || fail 'Docker enumeration unbounded'
vh_systemctl restart fixture >/dev/null 2>&1 && fail 'systemctl failure ignored'
grep -Fq -- '--kill-after=5 60 systemctl restart' "$VH_TEST_TIMEOUT_LOG" || fail 'systemctl unbounded'
grep -Fq -- '--property=TimeoutStartSec=600' scripts/lib/changes.sh || fail 'rollback execution unbounded'
# shellcheck source=scripts/vh-checkup.sh
source scripts/vh-checkup.sh
docker() { return 124; }
output=$(check_docker)
[[ $output == *'容器查询失败或超时'* && $output != *'没有容器把端口发布'* ]] || fail 'failed Docker query reported safe'
echo 'PASS timeouts'
