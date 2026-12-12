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
printf '%s\n' "${VH_TEST_SYSTEMD_RESULT-Result=success
ExecMainStatus=0}"
exit "${VH_TEST_SYSTEMD_EXIT:-0}"
SH
chmod 755 "$test_dir/bin/systemctl"
export PATH="$test_dir/bin:$PATH"
unset -f docker systemctl 2>/dev/null || true
export SYSTEMD_PAGER=invalid-pager PAGER=invalid-pager
vh_systemctl show fixture >"$test_dir/systemctl-output" || fail 'systemctl pager not disabled'
output=$(cat "$test_dir/systemctl-output")
[[ $output == $'Result=success\nExecMainStatus=0' ]] || fail 'systemctl pager not disabled'
[[ $SYSTEMD_PAGER == invalid-pager ]] || fail 'systemctl pager override leaked'
# shellcheck source=/dev/null
source <(sed -n '/^assert_service_success() {$/,/^}$/p' tests/integration/systemd-guard.sh)
declare -F assert_service_success >/dev/null || fail 'systemd result assertion missing'
assert_service_success fixture >/dev/null || fail 'successful systemd result rejected'
for result in $'Result=failed\nExecMainStatus=0' $'Result=success\nExecMainStatus=1' 'Result=success' 'ExecMainStatus=0' ''; do
  export VH_TEST_SYSTEMD_RESULT="$result"
  assert_service_success fixture >/dev/null && fail 'unsuccessful systemd result accepted'
done
unset VH_TEST_SYSTEMD_RESULT
export VH_TEST_SYSTEMD_EXIT=1
assert_service_success fixture >/dev/null && fail 'failed systemctl query accepted'
unset VH_TEST_SYSTEMD_EXIT
cat >"$test_dir/bin/timeout" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$VH_TEST_TIMEOUT_LOG"
exit 124
SH
chmod 755 "$test_dir/bin/timeout"
hash -r
detect_instance >/dev/null 2>&1 && fail 'Docker failure ignored'
grep -Fq -- '--kill-after=5 10 docker ps' "$VH_TEST_TIMEOUT_LOG" || fail 'Docker enumeration unbounded'
vh_docker inspect fixture >/dev/null 2>&1 && fail 'Docker inspection failure ignored'
grep -Fq -- '--kill-after=5 10 docker inspect fixture' "$VH_TEST_TIMEOUT_LOG" || fail 'Docker inspection unbounded'
VW_CONTAINER=fixture
vw_restart_check >/dev/null 2>&1 && fail 'Docker restart failure ignored'
grep -Fq -- '--kill-after=5 120 docker restart fixture' "$VH_TEST_TIMEOUT_LOG" || fail 'Docker restart unbounded'
vw_health_wait >/dev/null 2>&1 && fail 'Docker health probe failure ignored'
grep -Fq -- '--kill-after=5 10 docker inspect -f' "$VH_TEST_TIMEOUT_LOG" || fail 'Docker health inspection unbounded'
vh_systemctl restart fixture >/dev/null 2>&1 && fail 'systemctl failure ignored'
grep -Fq -- '--kill-after=5 60 systemctl restart' "$VH_TEST_TIMEOUT_LOG" || fail 'systemctl unbounded'
sshd_eff_for root >/dev/null 2>&1 && fail 'failed strict SSH query accepted'
grep -Fq -- "--kill-after=5 10 $SSHD_BIN -T -C" "$VH_TEST_TIMEOUT_LOG" || fail 'SSH effective query unbounded'
calls_before=$(wc -l <"$VH_TEST_TIMEOUT_LOG")
sshd_eff >/dev/null 2>&1 && fail 'timed out SSH query accepted'
[[ $(wc -l <"$VH_TEST_TIMEOUT_LOG") == $((calls_before + 1)) ]] || fail 'SSH timeout triggered another full query'
grep -Fq -- '--property=TimeoutStartSec=600' scripts/lib/changes.sh || fail 'rollback execution unbounded'
# shellcheck source=scripts/vh-checkup.sh
source scripts/vh-checkup.sh
docker() { return 124; }
output=$(check_docker)
[[ $output == *'容器查询失败或超时'* && $output != *'没有容器把端口发布'* ]] || fail 'failed Docker query reported safe'
echo 'PASS timeouts'
