# vaultwarden-hardening-manager 代码审查 TODO（对照 vbm）

- 审查日期：2026-12-04
- 审查对象：`main` @ `3d10b6b`（v0.6.2），全新克隆逐文件核对，非沿用旧结论
- 对照基准：vaultwarden-backup-manager 在 v1.6.3–v1.7.0 已落地的标准（受信任加载、发布纪律、验收记录、超时与边界声明）

## 本地基线（已实测）

- [x] 全部 39 个测试文件通过（`bash tests/check.sh`）；其中 access 三件套在默认 umask 下失败，原因是本沙箱临时文件组可写、被工具自身的安全预检正确拒绝，`umask 022` 后全过——是环境问题，不是代码问题
- [x] `shellcheck -x`（run.sh + scripts + lib + tests）零告警
- [x] 代码规模：Shell 共 7,360 行；入口 `vh-manager.sh` 313 行；`lib/` 已按主题拆 11 个模块

## 已经达到 vbm 标准、不要回退

- [x] 模块拆分已完成（`scripts/lib/*.sh`），不存在 vbm 当年 2,000 行单体的问题
- [x] run.sh 与 vh-launcher.sh 双入口都做目录链安全检查（root 所有、不可组/他人写入），日常入口复检
- [x] 全局锁：拒绝符号链接的 flock、冲突退出码 75、自动回滚用 `with_lock_wait` 等锁——2026-11 审计的确认/回滚竞态已闭环且有测试（test-boot-rollback、test-lock-skip）
- [x] 源码更新先预览、确认才更新；`UPDATE_REQUIRE_SIGNED=1` 可选签名校验（git verify-commit）
- [x] CI 有发布一致性门禁（test-release-policy.sh：VERSION / CHANGELOG / README 徽章 / 标签四者一致）+ gitleaks 密钥扫描
- [x] CI 在 Ubuntu 24.04 + Debian 12 容器里跑真实 SSH / PAM / sudo 认证集成——这一项比 vbm 还强
- [x] ROADMAP「版本纪律」已写明：标签与同名 Release 成对、既有标签不移动（正是 vbm 在 v1.7.0 上破的例，vhm 这边是写进纪律的）

## P0：受信任加载只做了一半——补上逐文件校验和 vh-changes.sh 入口

vbm 在 v1.6.3 的标准是 `vbm_source_trusted`：**每一个**被 source 的文件都单独验（普通文件、非符号链接、root 所有、不可组/他人写入），验不过拒绝启动。vhm 目前只有目录链检查，两个缺口：

- [x] `scripts/vh-common.sh` 逐个验证将加载的全部 shell 模块；`vh-changes.sh` 在 source 公共层前校验自身目录链
- [x] systemd 直调 changes 入口先验证公共脚本与模块；新增模块同样先校验再加载
- [x] 否定测试覆盖符号链接、组可写、异主文件及新增 SSH 模块拒绝加载

## P1：环境变量路径覆盖没有信任锚

- [x] 生产环境的配置路径覆盖需通过信任检查；任意临时路径仅允许隔离测试模式，已保留校验后的 systemd `VH_*` 传递
- [x] 新增测试证明生产环境伪造临时 `PAM_SSHD` 路径会被拒绝且不会修改目标

## P1：guard-boot 真机重启演练（老尾巴，项目自己也记着）

- [x] 2026-12-05 / 06 历史版本曾验证未确认变更回滚、已确认变更保留及重启后 SSH 新会话；适用范围见 `docs/安全与影响说明.md`，不再保存独立验收报告
- [x] 修复 systemctl 分页器卡点；验收脚本必须同时确认 `Result=success` 和 `ExecMainStatus=0`，并覆盖失败、缺失状态和查询失败的拒绝测试
- [x] 当前 v0.7.1 候选两机完整 `verify-reboot` 均输出最终 PASS、退出码 0，开机服务 Result=success、ExecMainStatus=0；2 机网络修复后再次真实重启，两机 Docker 与 1Panel 自动启动，Vaultwarden healthy 且本机 HTTP 200。未以历史版本结果替代当前候选验证

## P2：CI 矩阵比 vbm 薄（仅主套件部分）

- [x] CI 增加 Debian 12 / Ubuntu 22.04 的 root 与普通用户完整主回归矩阵
- [x] CI 增加 Ubuntu 22.04 / 24.04 真实 systemd 运行期集成矩阵
- [x] systemd CI 工作副本放在 `/var/lib` 下，检查祖先目录权限，避开 runner 可写的父链；容器副本显式设置属主，认证测试从隔离 fixture 加载
- [x] 修复后提交 `14f7c6e` 的 [GitHub Actions 运行 47642759111](https://github.com/OmenTwwnmfm/vaultwarden-hardening-manager/actions/runs/47642759111) 完整 9 项通过，线上门禁已核实

## P2：超时覆盖学 vbm v1.7.0 做一次系统排查

- [x] Vaultwarden Docker 查询、重启、健康等待与 systemctl 命令有明确时限；瞬时和开机回滚执行服务均限制 600 秒，见 `tests/test-timeouts.sh`

## P2：其余小项

- [x] 使用 `UPDATE_REQUIRE_SIGNED=1` 的签名提交和可信公钥前提已在手册、安全说明及配置示例中说明
- [x] 维护者专用 SSH 签名和仓库公钥已配置，GitHub 个人主页已追加相同指纹并保留原文；两机已通过最终代码的真实 [27] 预览、明确确认、强制签名校验及快进更新复验
- [x] SSH 管理文件拆分为密钥、状态、端口、认证四个库模块，主入口保留校验、加载及派发
- [x] CHANGELOG 已注记 v0.6.1 是不单独发布的中间标签；标签未移动
- [x] 脱敏测试覆盖嵌套 JSON、URL 凭据、短 base64 与路径保留边界

## 明确不是问题（查过，别再列）

- 自动回滚与前台确认的竞态：已由记录锁 + with_lock_wait 闭环
- 版本四处不一致：test-release-policy.sh 已在 CI 里把关
- 截图与改名残留：v0.6.2 完整菜单图已上线，兄弟项目链接已是新名
