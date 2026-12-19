# shellcheck shell=bash

_access_sudo_alternative_query() {
  local output
  command -v update-alternatives >/dev/null 2>&1 || {
    log_err '缺少 update-alternatives；请人工核对 update-alternatives --display sudo'; return 1;
  }
  output=$(LC_ALL=C update-alternatives --query sudo) || {
    log_err '无法查询 sudo 替代项；请人工核对 update-alternatives --display sudo'; return 1;
  }
  SUDO_ALT_VALUE=$(awk '/^Value: / { if (NF != 2) exit 1; value=$2; count++ } END { if (count != 1 || value == "") exit 1; print value }' <<<"$output") || {
    log_err 'sudo 替代项输出无法解析；请人工核对 update-alternatives --display sudo'; return 1;
  }
  [[ $SUDO_ALT_VALUE =~ ^/[A-Za-z0-9_./-]+$ && $SUDO_ALT_VALUE != *'..'* && $SUDO_ALT_VALUE != *'//'* ]] || {
    log_err 'sudo 替代项当前路径无法解析；请人工核对 update-alternatives --display sudo'; return 1;
  }
  awk '/^Alternative:/ { if (NF != 2 || $2 !~ /^\/[A-Za-z0-9_.\/-]+$/ || seen[$2]++ || $2 ~ /\.\.|\/\//) bad=1; count++ } END { exit bad || !count }' <<<"$output" || {
    log_err 'sudo 替代项列表无效或重复，停止修改'; return 1;
  }
  grep -Fxq "Alternative: $SUDO_ALT_VALUE" <<<"$output" || {
    log_err 'sudo 当前选择未注册为替代项，停止修改'; return 1;
  }
  SUDO_ALT_CLASSIC=no
  if grep -Fxq 'Alternative: /usr/bin/sudo.ws' <<<"$output" && _access_sudo_classic_available; then SUDO_ALT_CLASSIC=yes; fi
}

_access_sudo_classic_available() { [[ -x /usr/bin/sudo.ws ]]; }

access_sudo_alternative_restore() {
  local record=$1 previous
  [[ -f $record/sudo-alternative.prev && ! -L $record/sudo-alternative.prev ]] || return 1
  previous=$(cat "$record/sudo-alternative.prev") || return 1
  [[ $previous =~ ^/[A-Za-z0-9_./-]+$ && $previous != *'..'* && $previous != *'//'* ]] || return 1
  _access_sudo_alternative_query || return 1
  local choices
  choices=$(LC_ALL=C update-alternatives --query sudo) || return 1
  grep -Fxq "Alternative: $previous" <<<"$choices" || {
    log_err "原 sudo 替代项已注销，不能恢复；请核对 update-alternatives --display sudo（原选择 $previous）"; return 1;
  }
  [[ $SUDO_ALT_VALUE == "$previous" || $SUDO_ALT_VALUE == /usr/bin/sudo.ws ]] || {
    log_err 'sudo 默认选择已被其他操作改变，拒绝覆盖；请人工检查'; return 1;
  }
  if ! update-alternatives --set sudo "$previous" || ! _access_sudo_alternative_query || [[ $SUDO_ALT_VALUE != "$previous" ]]; then
    log_err "切回失败；请保留当前会话，人工执行 update-alternatives --set sudo $previous"
    return 1
  fi
}

access_sudo_ensure_classic() (
  local version previous record
  version=$(LC_ALL=C sudo -V) || return 1
  grep -Eq '^sudo-rs([[:space:]]|$)' <<<"$version" || return 0
  for record in "$VH_CHANGES"/*; do
    [[ -d $record ]] || continue
    if [[ $(cat "$record/status" 2>/dev/null) == pending ]]; then
      log_err "变更 ${record##*/} 尚未结束，不能在迁移中途切换系统 sudo"; return 1
    fi
  done
  log_warn '检测到 sudo-rs：vhm 无法通过 sudo -V 核对它的 PAM 认证方式和 sudoers 路径。请保留 root SSH 和应急控制台。'
  _access_sudo_alternative_query || return 1
  [[ $SUDO_ALT_VALUE != /usr/bin/sudo.ws ]] || { log_err 'alternatives 已选择 sudo.ws，但 sudo -V 仍为 sudo-rs；系统状态不一致'; return 1; }
  if [[ $SUDO_ALT_CLASSIC != yes ]]; then
    echo '经典 sudo 未安装或未注册。官方包名是 sudo，命令名为 sudo.ws；手动安装：apt-get install -y sudo'
    echo '仅请求安装官方 sudo 包，不请求卸载 sudo-rs 或更改 su；apt 依赖/维护脚本可能改变系统及默认实现，包安装不能由记录撤销。'
    VH_ASSUME_YES=0 confirm_yes '安装官方 sudo 软件包？输入 yes 才安装' || { log_err '已取消，未安装、未切换、未改 sudo/PAM 配置'; return 1; }
    apt_install sudo || { log_err '安装 sudo 失败，请检查 apt 输出及软件包状态；vhm 未继续修改 sudo/PAM 策略'; return 1; }
    version=$(LC_ALL=C sudo -V) || return 1
    if grep -Eq '^Sudo version ' <<<"$version" && ! grep -Eq '^sudo-rs' <<<"$version"; then return 0; fi
    _access_sudo_alternative_query || return 1
    [[ $SUDO_ALT_CLASSIC == yes && $SUDO_ALT_VALUE != /usr/bin/sudo.ws ]] || { log_err '安装后仍无法确认经典 sudo 替代项，请人工核对软件包'; return 1; }
  fi
  previous=$SUDO_ALT_VALUE
  echo "经典 sudo 已安装：/usr/bin/sudo.ws。将改变全系统默认 sudo：$previous → /usr/bin/sudo.ws。"
  echo '所有用户此后的 sudo 调用使用经典实现；su 和现有会话不受影响。切换单独记录，可在 [26] 按逆序回滚。'
  VH_ASSUME_YES=0 confirm_yes '切换全系统默认 sudo？输入 yes 才切换' || {
    log_err '已取消，未切换、未改 sudo/PAM 配置。手动命令：update-alternatives --set sudo /usr/bin/sudo.ws'; return 1;
  }
  _access_sudo_alternative_query && [[ $SUDO_ALT_VALUE == "$previous" && $SUDO_ALT_CLASSIC == yes ]] || return 1
  change_begin '切换系统默认 sudo：sudo-rs → 经典 sudo（sudo.ws）' sudo-alternative || return 1
  printf '%s\n' "$previous" >"$CHG_DIR/sudo-alternative.prev" || { change_status rolled_back; return 1; }
  trap 'if [[ $(cat "$CHG_DIR/status" 2>/dev/null) == pending ]]; then change_rollback "$CHG_ID"; fi' EXIT
  trap 'exit 130' INT TERM HUP
  if update-alternatives --set sudo /usr/bin/sudo.ws &&
    version=$(LC_ALL=C sudo -V) && grep -Eq '^Sudo version ' <<<"$version" &&
    ! grep -Eq '^sudo-rs' <<<"$version" && _access_sudo_alternative_query && [[ $SUDO_ALT_VALUE == /usr/bin/sudo.ws ]]; then
    change_status applied || { change_rollback "$CHG_ID"; return 1; }
    log_ok "已切换经典 sudo；变更 $CHG_ID 可在 [26] 回滚。"
  else
    log_err '切换命令或切换后版本/替代项验证失败，正在恢复原选择'
    change_rollback "$CHG_ID" || log_err "自动恢复失败，请执行 update-alternatives --set sudo $previous"
    return 1
  fi
) >&2
