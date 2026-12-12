#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
export VHM_TEST_MODE=1 VH_LOG=/dev/null
source scripts/vh-checkup.sh
fail() { printf 'FAIL checkup probes: %s\n' "$*" >&2; exit 1; }
mkdir "$test_dir/bin"
cat >"$test_dir/bin/curl" <<'SH'
#!/usr/bin/env bash
sleep 0.4
[[ ${*: -1} != *:81/ ]]
SH
chmod 755 "$test_dir/bin/curl"
export PATH="$test_dir/bin:$PATH"
docker() { printf 'first|0.0.0.0:80->80/tcp, :::80->80/tcp\nsecond|0.0.0.0:81->80/tcp\nthird|0.0.0.0:82->80/tcp\n'; }
hostname() { echo 127.0.0.1; }
docker_guard_on() { return 1; }
started=${EPOCHREALTIME/./}
check_docker >"$test_dir/output"
(( ${EPOCHREALTIME/./} - started < 1100000 )) || fail 'port probes remained serial'
output=$(<"$test_dir/output")
[[ $output == *'容器 first'*'容器 second'*'容器 third'* ]] || fail 'result order changed'
[[ $(grep -c '容器 first' "$test_dir/output") == 1 ]] || fail 'dual-stack port reported twice'
[[ $N_BAD == 3 && $output == *'127.0.0.1:80 实测可访问'* && $output != *'127.0.0.1:81 实测可访问'* ]] || fail 'reachability evidence changed'
listener_exit=124
ss() { return "$listener_exit"; }
fw_snapshot() { :; }
fw_type() { echo none; }
output=$(check_ports)
[[ $output == *'查询失败或超时'* && $output != *'对所有 IP 开放的端口：无'* ]] || fail 'failed listener query reported safe'
listener_exit=0
fw_type() { echo fixture; }
fw_label() { echo fixture; }
port_scope() { fail 'empty listener sent for firewall lookup'; }
output=$(check_ports)
[[ $output == *'对所有 IP 开放的端口：无'* && $output != *'放行范围无法判断'* ]] || fail 'empty listener list added a phantom port'
echo 'PASS checkup-probes'
