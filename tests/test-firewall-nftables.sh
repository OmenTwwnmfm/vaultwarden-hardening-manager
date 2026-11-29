#!/usr/bin/env bash
# 1Panel nftables 应能被 [15] 识别并只读展示，不能误进入 iptables/UFW 写入路径。
set -Euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
cat >"$T/bin/nft" <<'SH'
#!/usr/bin/env bash
[[ $* == 'list ruleset' || $* == '-nn list ruleset' ]] || exit 2
if [[ ${NFT_TEST_MODE:-} == native ]]; then
  printf '%s\n' 'table inet local_filter {' ' chain input { type filter hook input priority filter; policy accept;' ' tcp dport 23 drop' ' }' '}'
  exit 0
fi
if [[ ${NFT_TEST_MODE:-} == forward ]]; then
  printf '%s\n' 'table inet nft_1panel_docker {' ' chain forward { type filter hook forward priority filter; policy drop;' ' }' '}'
  exit 0
fi
cat <<'EOF'
table inet 1panel_filter {
 chain input {
  type filter hook input priority filter; policy drop;
  tcp dport 22 accept
 }
}
EOF
SH
cat >"$T/bin/iptables" <<'SH'
#!/usr/bin/env bash
exit 1
SH
cat >"$T/bin/ufw" <<'SH'
#!/usr/bin/env bash
echo 'Status: inactive'
SH
cat >"$T/bin/firewall-cmd" <<'SH'
#!/usr/bin/env bash
exit 1
SH
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH" VH_STATE="$T/state" VH_LOG=/dev/null
# shellcheck source=scripts/vh-firewall.sh
source scripts/vh-firewall.sh

fail=0
[[ $(fw_type) == 1panel-nftables ]] || { echo "FAIL 未识别 1Panel nftables：$(fw_type)"; fail=1; }
[[ $(backend) == nftables ]] || { echo "FAIL [15] 后端未映射为 nftables：$(backend)"; fail=1; }
[[ $(backend_label nftables) == 'nftables（只读）' ]] || { echo "FAIL nftables 后端标签错误"; fail=1; }
# 规则分析尚不能覆盖 nft 的集合、跳转和优先级语法，端口检查应保守返回 unknown。
[[ $(port_scope 22 tcp) == unknown ]] || { echo "FAIL 未能安全分析 nftables 时应返回 unknown"; fail=1; }
[[ $(NFT_TEST_MODE=native fw_type) == nftables ]] || { echo "FAIL 未识别默认接受的原生 nftables 输入链"; fail=1; }
[[ $(NFT_TEST_MODE=forward fw_type) != 1panel-nftables ]] || { echo "FAIL Docker 转发链被当作主机防火墙"; fail=1; }
screen=$(menu <<<0 2>&1) || { echo "FAIL nftables 菜单意外失败"; fail=1; }
[[ $screen == *'当前 nftables ruleset（只读）'* ]] || { echo "FAIL 菜单未展示 nftables ruleset"; fail=1; }
[[ $screen == *'nftables 已识别'* ]] || { echo "FAIL 菜单未说明识别结果与管理限制"; fail=1; }
[[ $screen != *'[1] 添加规则'* ]] || { echo "FAIL nftables 只读后端暴露了不安全的写入入口"; fail=1; }
[[ $screen != *'未检测到受支持的防火墙后端'* ]] || { echo "FAIL 已识别 nftables 却仍报告不支持"; fail=1; }
((fail == 0)) && echo 'PASS firewall-nftables'
exit "$fail"
