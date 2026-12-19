<div align="center">

# Vaultwarden Hardening Manager

**VPS 安全体检 · 分用户 SSH 登录 · 防火墙与 Fail2Ban · Vaultwarden 管理**

面向在 Ubuntu / Debian 上用 1Panel 部署 Vaultwarden 的管理员

![Platform](https://img.shields.io/badge/platform-Ubuntu%20%7C%20Debian-blue)
![Panel](https://img.shields.io/badge/panel-1Panel-1677ff)
![SSH](https://img.shields.io/badge/ssh-password%20%7C%20key%20%7C%20TOTP-16a34a)
![Protection](https://img.shields.io/badge/protection-Fail2Ban-dc2626)
![Version](https://img.shields.io/badge/version-0.9.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![CI](https://github.com/OmenTwwnmfm/vaultwarden-hardening-manager/actions/workflows/ci.yml/badge.svg)

[快速开始](#快速开始) · [主菜单预览](#主菜单预览) · [使用手册](docs/使用手册.md) · [更新日志](CHANGELOG.md)

</div>

---

## 项目简介

`vhm` 用来加固已运行的 Vaultwarden 和它所在的 VPS。先做一次只读体检，看看哪些端口对外开放、SSH 怎么验证登录、Fail2Ban 是否运行；体检结束后可逐项打开相应向导处理可管理的问题。改 SSH 端口或登录方式时，向导会先备份配置并启用自动回滚保护。

1Panel 继续负责部署、HTTPS 证书和反向代理；`vhm` 负责安全加固和 Vaultwarden 应用设置；兄弟项目 [vaultwarden-backup-manager](https://github.com/OmenTwwnmfm/vaultwarden-backup-manager)（`vbm`）负责备份与恢复。修改 Vaultwarden 前，`vhm` 只会提醒你前往 `vbm` 手动备份，不会自动调用备份任务。

**`v0.9.0` 新增 sudo-rs 显式切换、独立密码/密钥/TOTP 管理和管理员向导。** 双机回归、逐文件 ShellCheck、真实隔离认证、内核端口、独立 Vaultwarden 集成和操作者执行的整机重启验收均已通过。验收范围与隔离环境边界见[安全与影响说明](docs/安全与影响说明.md#v090-验收进度2026-12-19)，正式版本与 CI 状态见 [GitHub Releases](https://github.com/OmenTwwnmfm/vaultwarden-hardening-manager/releases) 和 [Actions](https://github.com/OmenTwwnmfm/vaultwarden-hardening-manager/actions)。源码更新仍默认验证提交、正式版本标签和发布链，存量安装请先按[维护者签名](docs/维护者签名.md)安装源码树外的信任文件。发现更新后仍须输入 `yes` 才应用。详见[更新日志](CHANGELOG.md)；[本地审查记录](docs/v0.9.0-local-review.md)保留初次静态审查时的历史状态。

## 快速开始

在 VPS 的 SSH 终端执行：

```bash
sudo git clone https://github.com/OmenTwwnmfm/vaultwarden-hardening-manager /opt/vaultwarden-hardening-manager
cd /opt/vaultwarden-hardening-manager
sudo bash ./run.sh
```

1. **首次配置：** 选 `[01]` 检查依赖并识别 Vaultwarden 实例。
2. **做一次体检：** 选 `[02]`，先看「注意」与「危险」。只想看报告时，可运行 `sudo vhm checkup`，不会进入处理菜单。
3. **按结果处理：** `[02]` 有可处理项时会询问是否打开菜单。选中一项后按向导确认，处理后自动刷新待处理列表。完整顺序见[快速开始指南](docs/快速开始.md)。

> **修改 SSH 前先打开 VPS 服务商的 VNC 控制台，并保留当前 SSH 会话。** 修改后用新连接验证成功，再回原窗口确认。

以后在任意目录运行 `sudo vhm` 即可打开菜单。使用 `[08] → [1]` 向导第 3 步高级选项的无 sudo 登录用户时，先执行 `su - root` 并输入 root 密码，再运行 `vhm`。已有安装仍使用旧仓址时，参见[仓库改名后的升级步骤](docs/使用手册.md#仓库改名后的升级)。

## 主菜单预览

![vhm v0.9.0 主菜单示例，由真实菜单渲染器生成，包含八类管理功能和 28 个操作，非测试证据](docs/menu-preview.svg)

上图直接使用当前 `VERSION` 与 `render_menu()` 自动生成，菜单编号为 `[01]`–`[28]`，不需要提供服务器截图。顶部的 `demo` 用户、端口及服务状态均为演示数据，不是服务器测试结果。旧 PNG 仅作历史素材，不代表新版菜单。下表列出八类菜单。

维护菜单或版本后，运行 `python3 tools/generate-menu-preview.py` 即可更新图片；仅需 Python 3 标准库，无需截图工具、字体下载或访问服务器。`bash tests/check.sh` 与 CI 自动检查图片是否同步，防止预览落后于代码。

| 分类 | 菜单 |
|---|---|
| 01 · 快速操作 | `[01]` 首次配置 / 识别 Vaultwarden 实例　`[02]` VPS 安全体检（含 Docker，可按项处理） |
| 02 · SSH 登录安全 | `[03]` SSH 状态　`[04]` 密码管理　`[05]` 密钥管理　`[06]` 2FA 管理　`[07]` 修改 SSH 端口　`[08]` SSH 登录方式　`[09]` 登录记录 |
| 03 · 1Panel 面板 | `[10]` 面板状态 `[11]` 修改面板端口 `[12]` 修改用户名 / 密码 `[13]` 切换监听地址 `[14]` 启动 / 停止 / 重启 `[15]` 应急重置 |
| 04 · 防火墙 | `[16]` 规则列表 / 添加 / 删除（1Panel iptables 与 UFW；nftables 只读展示） |
| 05 · Fail2Ban | `[17]` 安装 / 修改 SSH 防护配置　`[18]` 状态、封禁列表、解封 IP |
| 06 · Vaultwarden | `[19]` 状态总览　`[20]` 开启 / 关闭注册　`[21]` 后台 ADMIN　`[22]` 用户列表　`[23]` 安全选项 |
| 07 · 系统加固 | `[24]` 自动安全更新　`[25]` 内核网络参数加固 |
| 08 · 系统维护 | `[26]` 变更记录与回滚（含删除记录）　`[27]` 生成脱敏诊断报告　`[28]` 检查 / 更新项目源码 |

## 适用环境与边界

| 项目 | 说明 |
|---|---|
| 系统 | Ubuntu / Debian，使用 systemd 管理服务与回滚保护 |
| 权限 | 以 root 运行，或先通过 `sudo` / `su` 提权；项目目录需由 root 所有、普通用户不可写 |
| Vaultwarden | 主要面向 1Panel 应用商店的 Docker 部署；通过容器 `/data` 挂载识别实例，用户列表读取 SQLite |
| 1Panel 和防火墙 | 面板管理通过 1Panel v2 的 `1pctl`；`[16]` 可管理 1Panel iptables 和 UFW 规则，并只读识别 nftables |
| sudo | 管理员方案要求经典 sudo/PAM；Ubuntu 25.10+/26.04 默认 sudo-rs 时仅在授权/预检入口询问系统级切换，不原生支持 sudo-rs 双因素配置 |

没有识别到 Vaultwarden 实例时，仍可使用 SSH、防火墙、Fail2Ban 与系统体检。修改范围与恢复方式见[安全与影响说明](docs/安全与影响说明.md)。

## 操作确认输入

填写端口、IP、时间或菜单选项等字段时，格式错误会提示并重新询问该字段，保留前面填好的值。需要确认的操作会先显示改动内容；通常输入 `yes`（不区分大小写）继续，输入 `0` 返回管理台，填错可重输。防锁死确认期间若退出或超时，仍按向导说明回滚。查看体检报告、状态和登录记录不需要确认。

## 功能特点

### VPS 安全体检

`[02]` 一次检查整台 VPS，结果按 **正常 / 注意 / 危险** 标出，每项附一句处理建议：

- **端口与防火墙**：识别 1Panel 管理的防火墙（iptables / nftables）以及 UFW、firewalld。能判断时列出端口的放行范围，无法确认的端口另列在「放行范围无法判断」中。
- **Docker 绕过防火墙**：容器端口发布在 `0.0.0.0` 时，外网可以绕过 OpenResty 和主机防火墙直接访问。体检会标红并实测访问；检测到 1Panel v2 的 Docker 端口访问控制时降为提示。
- **SSH**：端口、密码登录、2FA、`authorized_keys` 权限、系统时间同步。
- **Fail2Ban**：是否安装、运行、有 sshd 防护，当前封禁多少 IP。
- **系统**：root 以外 UID 为 0 的账户、sudo 用户、自动安全更新、内核网络参数、是否需要重启。
- **1Panel**：面板服务、面板端口是否对所有 IP 放行、是否为默认端口、安全入口、面板 HTTPS。
- **Vaultwarden**：开放注册、后台状态与令牌类型、`DOMAIN` 是否为有效的 HTTPS 地址、数据目录权限、vbm 最近一次备份结果。

可在体检后的菜单关闭 SSH 的 X11 转发、安装或配置 Fail2Ban、应用建议的内核参数，以及关闭 Vaultwarden 的开放注册和后台、设置 `DOMAIN`、收紧数据目录权限。每项都需单独确认；体检只做本机检查，云服务器还要核对服务商的安全组。

### 防火墙管理与同步

- `[16]` 检测当前后端。1Panel iptables 模式更新 `1PANEL_BASIC` 链并保存到 1Panel 的规则文件；UFW 模式通过 `ufw` 命令写入其持久规则。
- 规则包含动作、地址族、TCP/UDP、端口和来源 IPv4/IPv6/CIDR。规则立即生效并显示在 1Panel 防火墙页面，重启后仍保留。
- 检测到 nftables 时，`[16]` 显示实时规则集，可刷新。增删规则请在 1Panel 或系统的 nftables 管理端操作。
- 可在 `[26]` 撤销规则改动。UFW 无法确认删除规则的原位置时会停止并提示人工处理，详见[使用手册](docs/使用手册.md#5-防火墙与-docker)。

### SSH 登录方式与 2FA

- `[08]` 按目标提供四个入口：管理员方案、配置某用户 SSH、只读检查、回滚。管理员向导四步选择账号、SSH 认证、sudo 认证并汇总确认；新账号须真正确认创建和设置密码，已有授权不重复添加。
- `[08] → [2]` 独立配置六种 SSH 模式：密码、密钥、密码 + TOTP、密钥 + TOTP、密钥 + 密码、密钥 + 密码 + TOTP；只影响所选用户，不授权 sudo、不关闭其他账号 SSH。分用户 Match 和 AllowUsers 集中写在 SSH 主配置末尾，不新增认证 drop-in。
- 管理员方案默认 SSH 三因素、sudo 验 root 密码 + root TOTP；也可选择登录用户密码 + 独立 sudo TOTP，或只验登录用户密码。SSH 与 sudo 分别绑定，不复用新种子；旧版共享绑定仍兼容管理，不能静默改变模式。
- 管理员迁移先保留 root 入口，必须在新 SSH 中直接运行验证命令，回原窗口确认后，再单独输入 yes 关闭 root SSH 并限制为唯一用户；最终再建一条新连接验证。root 口令模式还在 su / su-l 的 PAM 前置规则中禁止所有非 root 调用者使用 su（也禁止切换非 root 账户），且不能锁 root 密码。Ubuntu 26.04 隔离认证环境的 sudo-rs su / su-l 已验证，其他实现须另行核对。
- 向导第 3 步高级选项保留「无 sudo + su」三因素唯一入口，使用原有 su 策略，不修改 su PAM。详见[使用手册](docs/使用手册.md#47-高级无-sudo--su-方案)。
- 该方案的每次新 sudo 提权调用都重新验证账户密码和 TOTP，`timestamp_timeout=0` 关闭缓存。已打开的 root shell、root 权限程序和 vhm 菜单内的操作不会逐条重新认证；需要每条命令都受控时，还需单独设计 sudo 命令授权范围。
- 使用 `libpam-google-authenticator`，支持 Google Authenticator、Microsoft Authenticator、2FAS 等任意 TOTP 验证器。
- 不使用 `nullok`：没有绑定动态口令就无法登录，不留「没绑定就跳过」的后门。
- 绑定时在终端显示二维码（同时给出可手动输入的密钥和 `otpauth://` 链接），先校验一次动态口令，再显示 5 个一次性应急码。
- `[04]` 用系统 passwd 修改/锁定/解锁密码，必须确认并检查操作后状态；不可回滚，root 操作者不额外验证旧密码。`[05]` 按用户增删公钥，可回滚，拒绝删除最后一把或当前会话公钥。
- `[06]` 按 SSH 用户 / root sudo / legacy root SSH 区分绑定，敏感显示与重绑必须真确认；拒绝单独关闭可能被依赖的 TOTP。重绑有保护期与新连接验证，回滚恢复旧文件的前提是仍保存旧验证器。旧版共享绑定仍有跨 SSH / sudo 的防重放限制。
- 自动配置只接受可确认的 Debian / Ubuntu PAM 和 SSH 配置；自定义 Match、复杂 sudoers、NOPASSWD 或外部授权源会被拒绝，并提示人工审核。1Panel 网页终端须支持所选认证组合，容器终端不受影响。

### 防锁死保护

修改端口、启用或关闭 2FA、重新绑定动态口令时：

1. 先保存原配置，再启用 systemd 定时器和开机回滚服务；保护启用失败时取消修改。
2. 写入配置后执行 `sshd -t`，用 `sshd -T` 核对生效值，再重载 SSH（兼容 Ubuntu 22.10+ 的 `ssh.socket`）。
3. 保持当前会话，另开窗口按新方式登录，成功后回来输入 `yes`。确认状态保存后才停止定时器。
4. 输入其他内容会立即尝试回滚；超时或管理器被中断时，定时器会接手。

保护期内机器意外重启时，开机回滚服务 `vhm-guard-boot.service` 会把仍未确认的修改改回来。

修改端口时先同时监听新旧端口，确认新端口能登录后再关闭旧端口。Fail2Ban 通过 systemd 配置监视器（`sshd_config` 与整个 `sshd_config.d` 目录）和 5 分钟周期核对自动同步 sshd jail 端口。

### Fail2Ban

- 未安装时自动安装；配置失败次数、统计时间窗口、封禁时长和白名单（默认填入当前连接 IP）。
- 配置写入独立的 `/etc/fail2ban/jail.d/vhm-sshd.local`，不修改系统自带文件；SSH 端口与日志后端（auth.log / systemd journal）自动识别。
- 配置先经 `fail2ban-client -t` 检查，启动失败自动恢复原配置。
- `[18]` 查看状态与封禁列表，输入 IP 即可解封。

### 1Panel 面板

全部通过 1Panel 自带的 `1pctl` 完成（按 1Panel v2 实现），vhm 不直接修改 1Panel 数据库。

- **面板状态**：版本、服务状态、面板端口、安全入口（只显示前两位）、访问协议、监听方式，以及面板端口在防火墙中是否对所有 IP 放行。
- **修改面板端口**：先检查新端口未被占用、已在 1Panel 防火墙中放行，修改后等待面板在新端口启动；失败自动改回，也可在 `[26]` 回滚。
- **修改用户名 / 密码**：可先生成一个 20 位随机密码供粘贴，再由 `1pctl` 交互输入。不保存旧值，因此不能回滚。
- **切换监听地址**：只监听 IPv4，或监听 IPv6（同时接受 IPv4）。可回滚。
- **启动 / 停止 / 重启**：兼容 v2 的 `1panel-core` / `1panel-agent` 两个服务。
- **应急重置**：被面板挡在外面时自救，可取消安全入口、授权 IP、域名绑定、面板 HTTPS、两步验证或通行密钥。只列出当前版本 `1pctl reset` 支持的项目；必须输入项目名确认，且不能回滚，恢复访问后请立即在面板中重新设置。
- 不提供卸载和数据恢复，误操作代价太大。

### Vaultwarden 管理

- **开放注册 / 邀请注册**：分别开关。
- **后台 ADMIN**：开启时自动生成随机密码（只显示一次）或自己输入，`config.json` 中只保存 argon2id 哈希；不用时可一键关闭。
- **用户列表**：邮箱、注册时间、最近活动、是否开启两步验证、是否被禁用。只读打开 SQLite，不修改数据库。
- **安全选项**：密码提示、登录页显示提示、Send、紧急访问、可创建组织的用户、图标服务，支持一键推荐设置。
- **`[23] → [8]` DOMAIN**：查看生效值和来源，设置公开的 HTTPS 地址，或移除 `config.json` 的 `domain` 覆盖，恢复环境变量或默认值。DNS、证书和反向代理需另行配置。
- **`[23] → [9]` 数据目录权限**：预览并移除数据目录及已知敏感直接子项的组和其他用户权限。不会递归或改变属主；可在 `[26]` 恢复。
- 设置写入数据目录的 `config.json`，与在 `/admin` 页面保存的效果相同。它优先于 1Panel 应用参数，且 1Panel 升级或重建应用时不会被覆盖。`[19]` 显示每项的实际生效值和来源。

### 修改前备份提醒

每次修改 Vaultwarden 应用设置：

1. 确认修改前，vhm 会提醒你前往 `vbm` 手动执行一次完整备份。vhm 不会自动调用 vbm、不等待备份结果，也不会持有 vbm 的锁；请在备份完成后再继续。
2. 保存原 `config.json` 或原权限 → 原子写入或收紧权限 → 重启容器 → 等待健康检查（最长 120 秒）。
3. 健康检查失败自动恢复原 `config.json` 或权限并再次重启。

未安装 vbm 也不阻止 vhm 修改；只是无法获得备份副本。vhm 始终保存自己的变更记录供 `[26]` 回滚。收紧数据目录权限同样遵循此提醒流程。

### 系统加固

- **自动安全更新**：安装并启用 `unattended-upgrades`。只装系统安全更新，不升级容器和 1Panel 应用，不自动重启。
- **内核网络参数**：开启 SYN cookies，拒绝 ICMP 重定向与源路由，开启反向路径过滤（宽松模式，兼容 Docker），忽略广播 ping。写入 `/etc/sysctl.d/90-vhm-hardening.conf`，不修改 `ip_forward`。

### 变更记录与回滚

- 每次修改前保存涉及的原文件、权限和属主，记录在 `/var/lib/vaultwarden-hardening/changes/`。
- `[26]` 列出最近 30 条变更和占用空间，可按条回滚；回滚后自动重新加载 SSH、Fail2Ban、内核参数、1Panel 面板设置、防火墙规则或重启 Vaultwarden。密码记录标注不可回滚；sudo 实现切换须先撤销较新的 sudo/PAM 依赖。
- 可删除指定记录（支持 `3 5 8-12` 这样的多选和范围）、一键删除已回滚的记录，或只保留最近 N 条。活动的普通管理员、关闭 root SSH 与唯一 SSH 用户迁移记录受保护，须先整笔回滚才能删除。
- 自动清理：保留最近 50 条以及 90 天内的全部记录，更早的在下次修改时自动删除。防锁死保护中的记录及活动的普通管理员、关闭 root SSH、唯一 SSH 用户迁移记录不会被删除。
- 修改操作互斥，同时只能有一个在运行；冲突时以退出码 `75` 明确跳过。

### 全局快捷命令

- 每次通过 `sudo bash ./run.sh` 启动时，都会自动安装或修复 `/usr/local/bin/vhm`。
- 之后在任意目录执行 `sudo vhm` 即可进入菜单；无 sudo 的登录用户先用 `su - root` 切换，再执行 `vhm`。
- 启动菜单时，vhm 默认检查官方仓库的 `main` 分支。发现可更新的源码时，先显示当前版本、目标版本及目标提交新增的更新日志；没有新增日志时显示提交摘要。输入 `yes` 才更新并重新加载菜单，未确认时保留当前源码。
- 启动时的 GitHub 抓取最多等待 3 秒；`[28]` 手动检查最多等待 30 秒，命令到期后各有 1 秒退出宽限。网络不可用时直接继续使用本地源码。
- 启动时批量检查脚本和全部目录祖先的属主、权限与符号链接，保留完整信任校验。顶部状态在本次渲染中复用 SSH 生效值和容器环境，退出函数后即丢弃，下次刷新重新查询；修改和回滚仍独立复核实际配置。
- `/etc/vaultwarden-hardening.conf` 中的 `AUTO_UPDATE="notify"`（默认）在启动时检查并询问，旧值 `"apply"` 也按 `notify` 处理。`AUTO_UPDATE="off"` 只跳过启动检查，仍可在 `[28]` 手动检查、预览并确认。本地已跟踪文件有改动、当前不在 `main` 或网络不可用时会保留当前版本。
- 从 v0.5.0 升级时，只有明确设置了 `AUTO_UPDATE="apply"` 才需要在启动前改成 `"notify"`，让这次升级也先询问。没有配置文件时直接使用默认设置。
- `vhm` 指向当初克隆的项目目录。移动项目目录后，在新位置重新运行一次 `sudo bash ./run.sh`，进入菜单时会自动把 vhm 的 systemd 单元改到新位置。

## 文件与路径

| 用途 | 路径 |
|---|---|
| 配置（实例） | `/etc/vaultwarden-hardening.conf`（`600`） |
| 变更记录 | `/var/lib/vaultwarden-hardening/changes/` |
| 日志（已脱敏） | `/var/lib/vaultwarden-hardening/manager.log`（`600`，父目录 `700`） |
| SSH 配置 | `/etc/ssh/sshd_config` 中的分用户规则，及 `/etc/ssh/sshd_config.d/00-vhm.conf` 的全局设置 |
| 分用户公钥 | `/etc/ssh/vhm-authorized-keys/<用户>` |
| 分用户 TOTP | `/etc/security/vhm-access/<用户>/totp`（`600`）；旧 root 绑定使用 `/root/.google_authenticator` |
| 独立 sudo TOTP | `/etc/security/vhm-access/root/sudo-totp`（`600`，父目录 `700`） |
| Fail2Ban | `/etc/fail2ban/jail.d/vhm-sshd.local` |
| 后台服务 | `/etc/systemd/system/vhm-ssh-port-sync.{service,path,timer}`、`vhm-guard-boot.service` |
| 日志轮转 | `/etc/logrotate.d/vaultwarden-hardening` |
| 内核参数 | `/etc/sysctl.d/90-vhm-hardening.conf` |
| Vaultwarden 设置 | `<数据目录>/config.json` |

## 命令行

`sudo vhm` 进入交互菜单；无 sudo 的登录用户先用 `su - root` 切换，再执行 `vhm`。只读子命令：`checkup`、`ports`、`ssh-status`、`vw-status`、`vw-users`、`changes`、`diagnose`、`deps`、`version`；`rollback <变更ID>` 回滚一条变更。修改操作只在菜单中提供。

退出码：`0` 成功 · `1` 失败或取消 · `2` 实例无法确定 · `75` 另一个修改操作正在运行。

## 常见问题

**启用 2FA 后登录被拒怎么办？** 先确认系统时间已同步，再尝试用应急码登录。仍不行就在保护时间内什么都不做，等待自动回滚；或通过 VNC 登录，用 `vhm changes` 查看变更 ID 后执行 `vhm rollback <变更ID>`。

**为什么 root 选「密钥 + TOTP」后 `PermitRootLogin` 是 `yes`？** OpenSSH 的 `prohibit-password` 也会禁止 root 通过键盘交互输入动态口令。这个模式用 `AuthenticationMethods` 强制先过密钥、再过 TOTP，并关闭 SSH 密码认证。切回 root 的纯密钥模式会使用 `prohibit-password`；给普通用户设置 TOTP 不会改变 root 的登录规则。

**向导检测到 sudo-rs？** `[08]` 管理员方案在授权/预检时可提示将全系统默认 sudo 切为 `/usr/bin/sudo.ws`，影响所有用户，su 与现有会话不随 alternatives 切换改变；单独记录并可在 `[26]` 逆序切回。未安装时仅经确认请求官方 `sudo` 包（不是 sudo.ws 包），不请求卸载 sudo-rs。安装和切换分别要求真实输入 `yes`，即使 `VH_ASSUME_YES=1`，EOF 也取消。apply/verify 不弹切换提示。apt 维护脚本可能另行改变默认实现，包安装不能自动撤销。详见[手册](docs/使用手册.md#46-sudo-rs-内置切换与回滚)。

**1Panel「SSH 管理」显示的值和实际不一致？** `[08]` 按用户设置 SSH 登录方式，面板显示的全局值不一定适用于某个用户。通过 `[03]` 查看已配置的账号和对应模式，修改后再用新连接验证。

**1Panel 的网页「终端」用不了了？** 它通过 SSH 连接本机。所用账号启用 TOTP 后，网页终端也必须支持该认证组合。1Panel 的「容器终端」不走 SSH，不受影响。

**改了 1Panel 应用参数却不生效？** `config.json` 中的同名设置优先。用 `[19]` 查看每项的来源，在 vhm 中修改即可。

**修改 DOMAIN 为什么要重启？** vhm 直接修改数据目录中的 `config.json`，运行中的 Vaultwarden 不会自动重读这个文件。为使新配置立即生效，vhm 会重启 Vaultwarden 容器并等待健康检查，失败时恢复旧配置。只重启该容器，无需重启 VPS 或 1Panel；期间 Vaultwarden 会短暂不可用。

**防火墙里关了端口，外网还能访问 Vaultwarden？** Docker 发布的端口会绕过 ufw / firewalld。在 1Panel →「已安装应用」→ Vaultwarden →「参数」中取消「端口外部访问」，让容器只监听 `127.0.0.1`。

**提示「发现多个候选实例」？** 在 `/etc/vaultwarden-hardening.conf` 中填写 `VW_DATA_DIR`（容器 `/data` 对应的主机路径），再运行 `[01]`。

**vhm 和 vbm 的数据目录配置项一样吗？** 不一样。vhm 的 `/etc/vaultwarden-hardening.conf` 使用 `VW_DATA_DIR`；vbm 的 `/etc/vaultwarden-backup.conf` 使用 `DATA_DIR`。如果要在 vbm 中手动备份当前实例，两者应指向同一个 Vaultwarden 数据目录；vhm 不会读取 vbm 配置或自动启动备份。

## 安全声明

- 修改 SSH 前请确认能通过服务商控制台的 VNC 登录。
- 2FA 应急码请离线保存；手机丢失且应急码用完时，只能通过 VNC 恢复。
- 后台 ADMIN 密码只显示一次，请立即保存到密码管理器；不用后台时建议关闭，或在 1Panel 反向代理中限制 `/admin` 的来源 IP。
- 管理器需要从 root 所有且普通用户不可修改的目录运行；推荐按快速开始安装到 `/opt`。
- 诊断报告和日志只输出配置项名称、状态和路径，不输出令牌、哈希、密码等秘密值。
- 本项目不构成安全审计或安全保证，请自行评估风险。

## 贡献

欢迎提交 Issue 或 Pull Request。涉及 SSH、PAM、防火墙和容器启停的修改，请同时提供 shellcheck 结果、测试结果，以及防锁死和回滚路径的说明。不要在 Issue 中上传真实配置、应急码、令牌或未脱敏的日志；需要环境信息时请贴 `[27]` 的脱敏诊断报告。

## 开发与测试

CI 在每次推送和 Pull Request 时运行 ShellCheck、Bash 语法检查、全部测试、发布策略检查和密钥扫描。可以在 Debian / Ubuntu 下运行同样的脚本检查：

```bash
shellcheck -x run.sh scripts/*.sh scripts/lib/*.sh tests/*.sh tests/integration/*.sh
bash tests/check.sh
```

提交涉及 SSH、PAM、防火墙和容器启停的修改前，请先在本地跑通全部测试，并说明防锁死与回滚路径。

## 文档

- [快速开始](docs/快速开始.md)
- [使用手册](docs/使用手册.md)
- [安全与影响说明](docs/安全与影响说明.md)
- [路线图](ROADMAP.md)
- [更新日志](CHANGELOG.md)

## License

MIT License。详见仓库中的 `LICENSE`。
