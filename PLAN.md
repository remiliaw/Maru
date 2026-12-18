# Maru 邮箱开发计划

## Goal S8.2 · GitHub Actions CI 修复与跨平台构建验证（2026-12-18）

> **阶段定位**：本阶段为 `v0.1.0-beta.1`（Goal R1）公开发布之后的专项 CI 与跨平台编译修复工作，完整保留 R1 已完成的安装程序、便携版 ZIP、发布脚本、版本号、Git Tag 与 GitHub Pre-release，不重新执行 R1 发布流程。

- [x] **S8.2-A 修复 Linux 编译兼容性与条件编译卫生（P0）**：
  - **历史报错与根因**：此前 Ubuntu CI（[Run #49957798015](https://github.com/remiliaw/Maru/actions/runs/49957798015)、[Run #50015581704](https://github.com/remiliaw/Maru/actions/runs/50015581704)、[Run #50200237779](https://github.com/remiliaw/Maru/actions/runs/50200237779)）在 `Run strict Clippy` 阶段于 `ab_glyph-0.2.32/src/ttfp.rs:160,177` 触发 `error[E0616]: field face of struct PreParsedSubtables is private`。根因是 S7 为清理已撤回包将 `owned_ttf_parser` 从被 yank 的 `0.25.1` 升级至 `0.25.3`，后者将 `PreParsedSubtables.face` 改为私有并改用 `.face()` 方法；而仅在 Linux 目标经由 `sctk-adwaita 0.10.1 -> winit 0.30.13 -> i-slint-backend-winit 1.19.1` 引入的 `ab_glyph 0.2.32` 仍直接访问 `.face` 字段（Windows 目标不依赖 `sctk-adwaita`，故本地与 Windows Runner 未受影响）。
  - **最终修复**：在 `Cargo.lock` 仅执行最小补丁级更新 `ab_glyph 0.2.32 -> 0.2.33`（`Apache-2.0`，未撤回，上游正式适配 `owned_ttf_parser ^0.25.3`，零其他传递依赖变更、零大版本升级、未修改 `deny.toml` 或 `-D warnings`）。
  - **Linux 额外 `cfg` 清理**：同步清理非 Windows 目标下触发或潜在触发严格 `-D warnings` 的 `dead_code`/`unused_imports`/`unused_variables` 问题——[`sandbox.rs`](crates/mail-app/src/backend/css_layout/ultralight/sandbox.rs) 将 `mod integrity` 及测试导入收紧为 `#[cfg(windows)]`/`#[cfg(all(test, windows))]` 并条件化 `PipeHandle` 内部字段；[`integrity.rs`](crates/mail-app/src/backend/css_layout/ultralight/sandbox/integrity.rs) 移除不可达非 Windows stub；[`ultralight.rs`](crates/mail-app/src/backend/css_layout/ultralight.rs) 为仅 Windows 测试使用的 `make_v2_request` 补充 `#[cfg(windows)]`；[`tests_s8.rs`](crates/mail-core/src/storage/tests_s8.rs) 为仅 Windows 打印使用的 `t0`/`elapsed_ms` 补充 `#[cfg(windows)]`。
- [x] **S8.2-B & S8.2-C 修复 GitHub Actions 审计权限与 `cargo-deny` 工作流（P0）**：
  - **审计权限失败根因**：原 `supply-chain-audit` 使用 `rustsec/audit-check@v2`，其在 `cargo audit` 扫描完成后尝试调用 GitHub Checks API 创建 Check Run，受限于默认只读 `GITHUB_TOKEN` 权限而报错 `Resource not accessible by integration`。
  - **最小权限策略与 `cargo-deny` 修复**：在 [`.github/workflows/security.yml`](.github/workflows/security.yml) 顶层显式声明最小权限 `permissions: contents: read`（不启用 `write-all`、`checks: write` 或 `pull_request_target`，Fork PR 同样适用）；同时修正原 `EmbarkStudios/cargo-deny-action@v2` 中 `arguments: --locked check` 与 Action 默认 `command: check` 叠加重复传参的隐患，改为带缓存安装锁定版本 CLI（`cargo-audit 0.23.0` 与 `cargo-deny 0.22.3`，`cargo install --locked`）并直接执行 `cargo audit` 与 `cargo deny --locked check`。此外为 `cargo clippy` 补全 `--locked` 并按 `${{ runner.os }}-${{ runner.arch }}-cargo-v2-...` 隔离缓存键，保留原有 Ubuntu 系统依赖包列表（`pkg-config`、`libssl-dev`、`libdbus-1-dev`、`libxkbcommon-dev`、`libwayland-dev`、`libgl1-mesa-dev`、`libfontconfig1-dev`）。
- [x] **S8.2-D 本地与远程全链路验收结果**：
  - **Windows 本地回归**：`cargo check -p mail-core --locked`、`cargo check -p mail-app --locked`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo fmt --all -- --check`、`cargo clippy --workspace --locked -- -D warnings`、`cargo test --workspace --locked`（`mail-app` **23 通过 / 3 忽略**、`mail-core` **155 通过 / 7 忽略**、`real_mail` **1 忽略**，全工作区 **178 通过 / 0 失败 / 11 忽略**）、`cargo audit`（0 漏洞 / 10 条未维护信息性警告）、`cargo deny --locked check`（`advisories ok, bans ok, licenses ok, sources ok`）及 `scripts/security-release-check.ps1` **9/9 PASS**（Release `mail-app.exe` 20.85 MiB，PE `Subsystem=2`，固化 `maru-render.exe` SHA-256 `187a11e87e65...`）。
  - **远程 GitHub Actions（[Run #50206862485](https://github.com/remiliaw/Maru/actions/runs/50206862485)）3/3 通过**：
    - `Workspace Security Checks (windows-latest)`：`success`（178 通过 / 0 失败 / 11 忽略，格式/协议独立编译/严格 Clippy/Ultralight 清单校验全部通过）。
    - `Workspace Security Checks (ubuntu-latest)`：`success`（170 通过 / 0 失败 / 10 忽略，格式/协议独立编译/严格 Clippy `-D warnings`/Ultralight 清单校验全部通过）。
    - `Dependency Audit & Policy Check`：`success`（`cargo-audit 0.23.0` 0 漏洞 / 10 条 `unmaintained` 信息性警告；`cargo-deny 0.22.3` `advisories ok, bans ok, licenses ok, sources ok`，无新增依赖风险或许可证违规）。
  - **对 R1 Windows 安装与发布流程的影响**：`ab_glyph` 仅位于 Linux 依赖子树，未改变 Windows 依赖解析与二进制行为；已发布的 `v0.1.0-beta.1` Tag、GitHub Pre-release 及资产（`Setup.exe`、`Portable.zip`、`SHA256SUMS.txt`）均保持原样未做替换，后续版本打包将继续沿用既有 Release 检查与构建脚本。

### S8.2 平台边界与后续记录

- [ ] **Linux / macOS 实机运行与内核沙箱验证仍待完成**：Ubuntu CI 现已覆盖格式化、独立协议构建、严格 Clippy 与无头单元测试；但 Linux 与 macOS 实机的图形界面渲染、系统托盘/桌面通知、Keyring 原生凭据库解锁、内核级渲染沙箱（seccomp / Seatbelt）及附件来源标记仍待对应桌面平台阶段实机验收。
- [ ] **承接 R1 既有待办**：Windows Authenticode 发布者代码签名证书与安装向导 GUI/系统默认应用人工视觉实操验证仍按 R1 遗留项保留。

## Goal R1 · Windows 安装、卸载、用户数据保护与首个 GitHub Release（2026-12-18）

- [x] **R1.1 & R1.2 安装工具选型与 Windows 安装体验（`installer/windows/maru.iss`）**：
  - 选用官方 **Inno Setup 6.7.3**（`JRSoftware.InnoSetup`，SHA-256 校验通过，当前用户权限安装，不增加运行时依赖，无额外常驻服务或计划任务，支持 Windows 11 x64 `x64compatible`、简体中文/英文双语向导、Modern Dynamic 浅/深色自适应风格与既有 Maru 图标）。
  - 默认当前用户安装模式（`PrivilegesRequired=lowest`，无需管理员权限 / 无 UAC 提权），默认安装目录为 `%LOCALAPPDATA%\Programs\Maru`，与用户数据目录 `%LOCALAPPDATA%\Maru`（及自定义 `MARU_DATA_DIR`）严格分离；安装向导及静默安装均自动拒绝任何与数据目录、子目录或系统关键目录重叠的路径；默认不添加开机自启动，不强制设为系统默认邮箱客户端。
- [x] **R1.3 发布白名单、第三方许可确认与编译期固化完整性**：
  - 检查 Slint 1.19.1（`LicenseRef-Slint-Royalty-free-2.0`：在 `README.md` 与发布页展示 Slint 署名徽章并保留许可声明）及 Ultralight SDK `2.0.0-beta.3`（`LICENSE.txt` Free License V2 + `EULA.txt` + `NOTICES.md`，动态链接并随附完整声明与 LGPL 2.1 `WebCore` 源码链接），新增根级 [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) 与 [`CHANGELOG.md`](CHANGELOG.md)。
  - [`scripts/build-windows-release.ps1`](scripts/build-windows-release.ps1) 在独立 staging 目录按 14 项明确白名单组装发布文件（禁止 `.env`、`*.sqlite*`、`.pdb`、符号链接及目录联接），保持 Ultralight 目录结构与编译期固化 `maru-render.exe` SHA-256（`187a11e87e65...`）校验不变，缺失或校验失败时仍自动回退原生文本阅读。
- [x] **R1.4–R1.6 用户数据保护、标准卸载与覆盖升级机制**：
  - 统一工作区版本 `0.1.0-beta.1`（单源读取根 `Cargo.toml`，在 `crates/mail-app/build.rs` 与打包脚本中映射到 Windows PE/安装器数值版本 `0.1.0.2001` 与 `VS_FF_PRERELEASE`）。
  - 安装、覆盖升级（`0.0.9-beta.1` → `0.1.0-beta.1` → `0.1.0`）、同版本修复与普通卸载全程不读取、解密、重加密或删除用户数据库、系统凭据、草稿、发件箱队列、`.env`、外部另存附件或安装目录内用户额外文件；升级前复用同一 `AppId`（`{B7D5A3F1-6C2E-4E8B-9A41-2F7E8D1C4B90}`）且通过 SemVer 比较阻止低版本（含 Beta < 稳定版）降级覆盖。
  - 在 `crates/mail-app/src/icon.rs` 响应 `WM_QUERYENDSESSION`/`WM_ENDSESSION` 触发有序事件循环退出与后台落盘；安装脚本与卸载脚本通过 Windows Restart Manager（`rstrtmgr.dll`，标志 `0` 非强杀）请求运行中（含托盘驻留）实例优雅退出后再替换或清理文件；普通卸载弹窗与静默卸载默认保留全部用户数据，不删除用户后来手动放入安装目录的文件或他处便携版实例。
- [x] **R1.7 & R1.8 Windows 系统集成与免安装便携版 ZIP**：
  - 安装版在 `HKCU` 注册 `Maru.Mailto`、`Software\Maru\Capabilities`、`RegisteredApplications` 及 `AppUserModelId\Maru.Mail.Desktop`（供用户在系统「默认应用」中选择，绝不修改 `UserChoice`），`crates/mail-app/src/notifications.rs` 与 `icon.rs` 仅在当前 `exe` 路径与已注册安装路径一致时启用 `Maru.Mail.Desktop`（启动绝不因通知注册失败受阻）；卸载时按可执行路径所有权校验清理，绝不误删用户手动注册的便携版协议。
  - 同步生成 `Maru-0.1.0-beta.1-Windows-x64-Portable.zip`（含 `PORTABLE-README.txt`），不写入注册表或快捷方式，并明确提示其本地数据与凭据仍依赖当前 Windows 用户环境的 `%LOCALAPPDATA%\Maru` 与 Windows 凭据管理器。
- [x] **R1.9–R1.11 自动化发布构建、隔离生命周期验收与性能回归**：
  - `scripts/security-release-check.ps1` **9/9 PASS**；`cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`（`mail-core` **155 通过 / 7 忽略** + `real_mail` 1 忽略、`mail-app` **23 通过 / 3 忽略**，全工作区 **178 通过 / 0 失败 / 11 忽略**）、`cargo audit`（0 漏洞）、`cargo deny --locked check`、`real_ultralight_sandboxed_rendering_and_reuse`（Job 峰值提交 **34.04 MiB**）全部通过。
  - [`scripts/test-windows-installer.ps1`](scripts/test-windows-installer.ps1) 使用隔离测试 `AppId`、独立 `HKCU` 命名空间与临时 `MARU_DATA_DIR` 完成 **8 项自动化场景全部通过**（`R1-A0`、`R1-F1` 便携版中文空格路径离线启动、`R1-C0` 数据目录重叠拦截、`R1-A1` 首次非管理员中文空格路径安装、`R1-D1` 覆盖升级与修复、`R1-D2` SemVer 降级阻止、`R1-E1` 运行中实例 Restart Manager 优雅退出、`R1-E2` 普通卸载数据/额外文件/便携协议保留及重装 `database_id`/`key_id` 恢复），本机真实 `%LOCALAPPDATA%\Maru` 与生产注册表零改动；另如实标记 `R1-UI1`（图形向导交互点击取消/重试按钮）与 `R1-OS1`（Windows 设置图形界面选中及 Toast 视觉横幅）为 `NOT_TESTED`（自动化静默模式下未做人工图形点击）。
  - **体积与性能回归**：Windows Release `mail-app.exe` 为 `21,858,816` 字节（**20.85 MiB**）；安装版 14 文件磁盘占用 **81.77 MiB**（`85,745,587` 字节）；免安装版 15 文件解压占用 **81.77 MiB**（`85,747,110` 字节）；`Maru-0.1.0-beta.1-Windows-x64-Setup.exe` 为 `26,069,361` 字节（**24.86 MiB**，`NotSigned`，SHA-256 `f65dc7e7d04ba30adb8a068859a39c0be49007302be3204112ea9bcc04e6afb4`）；`Maru-0.1.0-beta.1-Windows-x64-Portable.zip` 为 `34,800,782` 字节（**33.19 MiB**，SHA-256 `d667316e8b078e10bfcfd6b47e201122f727f1c0a8dba0a74e2b3676c9eee37e`）。`measure-reader.ps1 -Rounds 1`（744 次采样）：切信中位 **153 ms** / P95 **293 ms**（S8.1 基线 154 / 288 ms），双进程工作集合计峰值 **79.17 MiB**（主进程 **36.46 MiB**、私有内存 **18.42 MiB**、辅助进程 **43.89 MiB**；S8.1 基线 78.92 MiB），空闲均值 **32.32 MiB**（S8.1 基线 32.04 MiB）。
- [x] **R1.12 & R1.13 文档、发布脚本与 Pre-release 准备**：
  - 已更新 [`README.md`](README.md)、[`docs/guide.md`](docs/guide.md)、[`docs/security.md`](docs/security.md)、[`CHANGELOG.md`](CHANGELOG.md)、[`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) 与 [`scripts/publish-github-release.ps1`](scripts/publish-github-release.ps1)，准备推送 `main`、创建标签 `v0.1.0-beta.1` 并通过 GitHub Releases 公开发布首个测试版（Pre-release）。

### R1 遗留事项与 R2 建议

- [ ] **Windows Authenticode 发布者数字签名**：当前测试安装包与可执行文件均未进行 Authenticode 签名（`NotSigned`），Windows SmartScreen 可能提示未知发布者；后续正式发布配置证书后须按 `maru-render.exe` 签名 → 编译并固化哈希至 `mail-app.exe` → 签名 `mail-app.exe` → 生成并签名 `Setup.exe` → 生成 `SHA256SUMS.txt` 顺序执行。
- [ ] **人工 GUI 向导与系统默认应用实操确认**：补齐交互式向导取消/文件占用重试弹窗以及 Windows 11「设置 → 默认应用」与通知横幅的人工视觉验收。
- [ ] **R2 规划方向**：评估安全自动更新检查与签名校验流程、macOS（`.dmg` / Keychain / Seatbelt）与 Linux（AppImage / `.deb` / Secret Service / seccomp）跨平台打包，以及应用内部专用的数据导出/彻底清除工具。

## Goal S8.1 · 公共后缀与域名认证准确性加固（2026-12-17）

- [x] **已确认 P0 问题与独立复现结果**：
  - **根因**：此前 `crates/mail-core/src/security/domain.rs` 依赖手工维护的 223 项 `PUBLIC_MULTI_LABEL_SUFFIXES` 列表；当遇到未收录的多级公共后缀（如官方 PSL 收录的 `co.at`）时，`organizational_domain` 退回末尾两段截取，将 `bank.co.at` 与 `attacker.co.at` 均误判为 `co.at`，进而使 `evaluate_authentication` 将不同注册主体错判为对齐并返回 `AuthVerdict::Verified`（绿色「域名认证通过」）。
  - **修复前独立复现**：新增独立回归测试 `security::auth::tests::s8_1_repro_separate_co_at_domains_must_not_align_or_verify` 并先于修复运行，`organizational_domain("bank.co.at")` 实际返回 `Some("co.at")` 触发断言失败，完整复现 `co.at` 误判。
- [x] **最终公共后缀实现方案、数据来源与更新机制**：
  - 在 `crates/mail-core/Cargo.toml`（`mail-protocols` 特性下）引入锁定离线依赖 `psl = "=2.1.280"`（`default-features = false`，仅新增 `psl` 与 `psl-types = "=2.0.11"` 共 2 个 `#![no_std]` / `#![forbid(unsafe_code)]` / `MIT/Apache-2.0` crate，零运行时联网、零启动解析线程、零 `deny.toml` 规则放宽）。
  - **数据来源与更新方式**：基于官方 Mozilla Public Suffix List（`https://publicsuffix.org/list/public_suffix_list.dat`，`psl 2.1.280` 内置 10,603 条 ICANN 与 PRIVATE 规则，由上游 `addr-rs/psl` 在发布期预编译为原生 Rust 静态查找表 `src/list.rs`）；Maru 仅通过受控锁定的 `Cargo.toml` / `Cargo.lock` 补丁更新并经 `cargo audit`、`cargo deny` 与全量回归验收后随版本发布更新，不在构建期或运行期联网拉取可变列表。
- [x] **公共后缀、共享托管域名与组织域处理规则（`security/domain.rs`）**：
  - 移除手工列表 `PUBLIC_MULTI_LABEL_SUFFIXES` 与未知后缀末尾两段回退猜测；导出统一结构 `SuffixKind`（`Icann` / `Private` / `Unknown`）、`ParsedDomain`、`parse_domain` 与 `same_organizational_domain`，保持 `organizational_domain`（ASCII 零堆分配快路径）与 `registrable_domain`（仅作显示/启发式回退，严禁用于高信任认证）签名兼容。
  - 完整支持 ICANN 与 PRIVATE 区域（`github.io`、`pages.dev`、`s3.amazonaws.com`、`blogspot.com`、`vercel.app` 等）、多级/三级及以上公共后缀（`co.at`、`co.uk`、`nsw.edu.au`、`sth.ac.at`）、PSL 通配符规则（`*.ck`、`*.kawasaki.jp`）、PSL 例外规则（`!www.ck`、`!city.kawasaki.jp`）、Unicode 与 Punycode 等价归一化、大小写无关比较及单末尾根域点；拒绝裸公共后缀、未知后缀、`localhost`/`.localhost`、IP 字面量、双尾点、空标签、非法 LDH 字符、无效 Punycode 与 BiDi/控制字符。
- [x] **发件人身份认证与反钓鱼联动加固（`auth.rs` / `sender.rs` / `links.rs`）**：
  - `auth.rs`：`evaluate_authentication` 按 `authserv_id` 分组评估可信接收边界内的多条 `Authentication-Results`（严禁跨不同 `authserv_id` 拼接生成 `Verified`，同时跨组保留失败与冲突检测）；`parse_method_segment` 检测单段重复/冲突字段及 DKIM `header.d` 与 `header.i` 组织域不一致（新增 `has_conflicting_fields` 并保持 `#[serde(default)]` 兼容旧缓存）；`dmarc=permerror`/`temperror` 阻断 `Verified`；未知/自定义 ICANN IMAP 服务器的 `TrustBoundary` 收紧为仅精确匹配该主机本身（`trusted_exact_hosts`），IP/`localhost`/未知后缀/PRIVATE 共享平台保持空边界（保守 `Unverified`）；保留 `spf=fail` + 对齐 `dkim=pass` + `dmarc=pass` 正常转发兼容性。
  - `sender.rs` & `links.rs`：保持 `co.at`、共享托管租户在 `Reply-To` 跨域提示、正反钓鱼链接对比及 `browser.rs` 预览风险元数据中的隔离一致性；裸链接文本支持识别多级已知 PSL 后缀同时避免误报 `README.md`/`main.rs` 等文件名。
- [x] **新增与调整测试及全量验证结果**：
  - 新增/扩展覆盖 S8.1-E A–E 全部场景：`mail-core` 库测试由 149 项增至 **155 项通过 / 7 忽略**（移除旧手工列表排序测试 1 项，新增 `offline_psl_covers_icann_private_wildcards_exceptions_idn_and_invalid_inputs`、`org_domain_comparison_isolates_public_suffixes_and_shared_tenants`、`s8_1_repro_separate_co_at_domains_must_not_align_or_verify`、`s8_1_auth_matrix_covers_psl_idn_conflicts_and_multi_authserv_isolation`、`isolates_public_suffix_and_shared_hosting_reply_to_domains`、`enforces_psl_and_shared_tenant_isolation_without_false_positives_on_filenames`、`preview_read_flags_psl_and_shared_tenant_link_mismatches` 共 7 项，并收紧 2 处自定义 IMAP 边界断言；`storage::tests_s8` 10/10 继续通过）；`mail-app` 测试由 21 项增至 **22 项通过 / 3 忽略**（新增 `s8_1_reading_security_rejects_separate_psl_orgs_and_isolates_accounts`，并扩展 `integration_tests.rs` `verify_s8_auth_badge_desktop` 实测 Slint `AppWindow` 认证徽章、切信防残留及 Gmail/QQ 跨账号边界隔离）。全工作区共 **177 项通过 / 0 失败 / 11 忽略**。
  - 全量检查全部通过：`cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`、`cargo audit`（0 漏洞）、`cargo deny --locked check`（`advisories ok, bans ok, licenses ok, sources ok`）、`scripts/security-release-check.ps1`（9/9 `PASS`）、`real_ultralight_sandboxed_rendering_and_reuse`（Job 峰值提交 **34.62 MiB**）及 `chrome_preview`（Chrome + Node.js，5.82 s）。
- [x] **性能与体积影响**：
  - Windows Release 主程序 `mail-app.exe` 体积由 `21,108,736` 字节（**20.13 MiB**）变为 `21,855,232` 字节（**20.84 MiB**，净增 `+746,496` 字节 / `+0.71 MiB`）。
  - `./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 1`（778 次采样）：双进程工作集合计峰值 **78.92 MiB**（主进程峰值 **36.73 MiB**、私有内存峰值 **18.39 MiB**、辅助进程峰值 **44.00 MiB**），空闲均值 **32.04 MiB**，切信中位 **154 ms** / P95 **288 ms**，严格低于 100 MB 红线且切信无性能退化。

### S8.1 安全边界与后续遗留事项

- [x] **离线认证边界已核对**。Maru 依据账号可信接收边界内的 `Authentication-Results` 和内置公共后缀列表（`psl = "=2.1.280"`）判断域名对齐，不联网查询 DNS 记录或 DKIM 公钥。未知顶级域采用保守策略。对于已有顶级域下尚未被离线 PSL 收录的新增多级公共后缀或 PRIVATE 托管规则，组织域识别可能存在滞后，因此需要在发布前检查静态 PSL 数据更新。绿色「域名认证通过」仅表示现有证据支持域名对齐，不能保证正文、链接或附件安全。
- [ ] **每次正式版本发布前检查 `psl` 锁定版本及执行相关回归测试**。在正式版本发布前核查 `psl` 依赖锁定版本与 Mozilla PSL 上游变更，必要时更新并执行多级后缀、共享租户、通配符和例外规则回归测试。
- [ ] **承接 S8 待办项**：Windows Authenticode 正式代码签名证书、macOS/Linux 跨平台实机编译与原生凭据库/沙箱/来源标记验证仍待对应发布与平台阶段完成。

## Goal S8 · 安全验收缺陷修复与数据可恢复性加固（2026-12-17）

- [x] **S8.1 & S8.2 修复数据库密钥覆盖、备份恢复与 v7/v8→v9 安全兼容升级（P0）**：
  - **已复现根因**：原 `storage.rs` / `crypto.rs` 使用基于路径派生的 `scope_id_for_path` 作为唯一密钥标识，在同路径新建库时直接覆盖系统凭据库 `db-v1:<scope_id>`，导致移走旧库、同路径建新库再恢复旧库后稳定触发 `StorageError::KeyMismatch`（独立回归 `s8_repro_restore_original_db_after_recreating_at_same_path` 复现确认）；移动/重命名数据库亦无法匹配原密钥。
  - **最终密钥管理架构（v9 / 加密格式 v2）**：在 `crates/mail-core/src/storage/crypto.rs` 与 `crates/mail-core/src/storage/migrate.rs` 为每个独立数据库通过 `getrandom` 生成不可预测的持久化随机身份 `database_id`（`db2-<32hex>`）与独立 `key_id`（`k2-<32hex>`），在系统凭据库使用严格隔离的 `db-v2:<key_id>` 命名空间（`allocate_unused_key_id` 在写入前验证不存在冲突条目）；`key_check` 通过 `v2|storage_meta|key_check|<database_id>|<key_id>` AAD 强绑定数据库身份，严禁把明文密钥写入 SQLite、日志或磁盘，且**绝不**仅凭不可信磁盘 `storage_meta` 删除或覆盖凭据库已有密钥。
  - **旧版本升级与异常恢复策略**：S6（v8）加密库在通过原 `db-v1:<scope_id>` 校验解密后，复用原有 256 位主密钥原地升级为 v9（零整库重加密，并保留原 `db-v1:` 密钥以确保升级前 S6 备份仍可恢复）；旧版 v7 明文库在单事务内原子加密升级至 v9 后执行 `VACUUM` + WAL 截断擦除旧页。严格区分 9 类数据库状态（首次创建、v7 明文、S6 v8、v9、损坏库 `DatabaseCorrupted`、损坏元数据 `CorruptedMetadata`、凭据库暂不可用 `KeyStoreUnavailable`、密钥缺失 `MissingKey`、密钥不匹配 `KeyMismatch`、不支持版本 `Schema`）；事务或提交失败仅清理本次分配且尚未提交的 `k2-` 密钥，遇未知表或 `KeyError::Unavailable` 拒绝自动覆盖或重新初始化。
  - **密钥生命周期**：`clear_local_cache` 保留账号、草稿、发件箱、加密元数据与数据库密钥；`remove_account` 仅擦除目标账号数据并保留其他账号与数据库密钥。
- [x] **S8.3 修复发件人认证缺失对齐证据误判与界面信任文案（P0）**：
  - **已复现根因**：原 `security/auth.rs::evaluate_authentication` 在 SPF/DKIM 均通过分支使用 `None => true` 与 `.is_none_or(...)`，在缺失 `From` 域名或缺失 `smtp.mailfrom`/`header.d`/`header.i` 对齐证据时仍返回 `AuthVerdict::Verified`（独立回归 `s8_repro_missing_alignment_evidence_must_be_unverified` 复现确认）。
  - **保守认证规则与公共后缀完善**：在 `security/domain.rs` 建立有序离线多级公共与共享托管后缀表 `PUBLIC_MULTI_LABEL_SUFFIXES`（223 项，覆盖主要 ccTLD 及 `github.io`/`pages.dev`/`amazonaws.com` 等共享平台）并导出 `organizational_domain`（拒绝裸公共后缀/单标签/IP）；`security/sender.rs` 与 `TrustBoundary::from_account` 同步切换至 `organizational_domain`。`evaluate_authentication` 严格要求在截断外部 `Received` 跳点前观察到可信接收边界跳点（`saw_trusted_receiving_hop`）、有效 `From` 组织域与显式对齐证据；全量扫描边界内多条记录并检测 DMARC/DKIM/SPF 冲突，兼容正常转发（`spf=fail` + 对齐 `dkim=pass` + `dmarc=pass`）与多 DKIM 签名场景；无新增联网或 DNS 查询。
  - **界面信任文案**：将正面/异常标签调整为「域名认证通过（...）」「域名认证未通过（DMARC/DKIM/SPF）」「发件域名不一致」「身份信息存疑」，`reader.slint` 增加 `auth-level > 0` 守卫确保未核验不展示绿色徽章。
- [x] **S8.4 数据库迁移内存与资源预算优化（P1）**：
  - 重构 `migrate.rs` 中全部 11 张表的 v7→v9 迁移路径，彻底消除 `outbox`、`drafts`、`messages`、`inline_images`、`attachments`、`message_auth` 全表 `Vec` 加载；对载荷表采用基于主键/`rowid` 游标分页（`MigrationLimits`: `batch_max_rows=64`、`batch_max_bytes=4 MiB`、`max_record_bytes=64 MiB`），在 SQL 层预检记录字节长度超限后立即返回 `StorageError::MigrationBudgetExceeded` 并完整回滚（零静默丢弃、零数据清空），逐条拉取加密并立即 `zeroize` 释放明文缓冲。
  - Release 实测迁移含 17 条共 12 MiB 合成 MIME 发件箱（含单封 4 MiB MIME）与 8 条大草稿的 v7 库：耗时 **436.44 ms**，进程工作集净增仅 **+5.20 MiB**，峰值增量 **+5.90 MiB**。
- [x] **S8.5 完善 Ultralight 辅助程序发布完整性保护（P1）**：
  - 在 `crates/mail-app/Cargo.toml` 复用已锁定 `sha2 = "=0.11.3"`（Windows `build-dependencies`），于 `build.rs` 在 Release 编译期将 `maru-render.exe` 精确大小与 SHA-256 编译固化进 `mail-app.exe` 只读常量（不依赖同目录明文文本）。
  - `sandbox/integrity.rs` 在冷启动前通过 `FILE_FLAG_OPEN_REPARSE_POINT` 校验 6 个官方 SDK 文件与 `maru-render.exe`（非目录、非重解析点、PE `MZ` 头、大小边界）；Release 构建强制校验编译固化哈希（`helper_hash_unpinned` / `helper_sha256_mismatch` 严格 fail-closed 并回退原生文本），开发构建在未固定时允许本地调试辅助程序。更新 `ultralight/build.ps1`（新增 `-ExpectedHelperSha256`、`-WriteChecksumReport`）与 `scripts/security-release-check.ps1`（自动将 `maru-render.exe` 哈希传入 Release 编译校验并报告 Authenticode 状态）。
- [x] **S8.6 & S8.7 全量安全回归与性能复测**：
  - 核对新增测试：`mail-core` 库测试由 136 项增至 **149 项通过 / 7 忽略**（新增 9 项 `storage::tests_s8`、2 项 `security::auth`、1 项 `security::domain` 等覆盖 S8.6 A/B/C 全部场景，另有 1 项原有子测试拆并覆盖），`mail-app` 由 20 项增至 **21 项通过 / 3 忽略**（新增 `s8_reading_security_hides_badge_without_alignment_evidence`，并扩展 `ultralight.rs` 辅助程序固定/篡改测试与 `integration_tests.rs` 桌面认证徽章校验），全工作区共 **170 项通过 / 0 失败 / 11 忽略**。
  - `cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo audit`（0 漏洞）、`cargo deny --locked check`、`scripts/security-release-check.ps1`（9/9 `PASS`，Release `mail-app.exe` **20.13 MiB**，PE `Subsystem=2`，已嵌入辅助程序哈希 `187a11e87e65...`）全部通过。
  - 真实环境测试全部通过：`chrome_preview`（Chrome + Node.js，6.86 s）、`real_ultralight_sandboxed_rendering_and_reuse`（Job 峰值提交 **34.01 MiB**）、`aggregate_reply`、`reader_scroll_loads_only_visible_strips`、`windows_sandbox`（3/3）、`attachments::origin`（NTFS MOTW 3/3）、`mailbox_10000`（首屏中位 **0.883 ms** / 流式 AEAD 搜索 **25.169 ms**）。
  - `./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 1`（798 次采样）：双进程工作集合计峰值 **79.33 MiB**（S7 基线 78.20 MiB；主进程峰值 **36.45 MiB**、私有内存峰值 **18.05 MiB**、辅助进程峰值 **43.91 MiB**），空闲均值 **32.13 MiB**（S7 基线 31.39 MiB），切信中位 **160 ms** / P95 **336 ms**（S7 基线 154 ms / 301 ms），严格低于 100 MB 红线。

### S8 安全边界、剩余风险与跨平台待验证项

- [ ] **数据库备份恢复前置条件**：新版数据库备份恢复依赖**同一台设备、同一系统用户且操作系统凭据库（Windows Credential Manager / macOS Keychain / Linux Secret Service）中对应 `db-v2:<key_id>`（及升级前 S6 备份所需的 `db-v1:<scope_id>`）密钥未被手动清除**；若系统重装、更换设备或清空凭据库且无原密钥，加密备份不可解密（本阶段未引入跨设备恢复口令或云端密钥托管）。
- [ ] **Windows 代码签名（Authenticode）边界**：`mail-app.exe` 与 `maru-render.exe` 在 Release 构建期间已实现编译期 SHA-256 固化校验，但当前本地环境无发布者代码签名证书，产物 `Authenticode=NotSigned`。因此本地防篡改前提是受信任分发渠道保障 `mail-app.exe` 未被替换，后续正式签名分发阶段需为两个可执行文件同时签发 Authenticode 签名；运行时冷校验与 `CreateProcessW` 之间仍存在常规本地同权限目录写竞争（TOCTOU）物理边界（在普通用户安装目录不可写或未来配合签名校验时可进一步收窄）。
- [ ] **发件人认证与公共后缀边界**：离线 `PUBLIC_MULTI_LABEL_SUFFIXES` 覆盖常用公共二级后缀与主流共享托管后缀，冷门小众后缀仍按两段组织域处理；客户端不执行外部 DNS/DKIM 公钥查询，评估结果以账号可信接收边界内 `Authentication-Results` 为准，且绿色「域名认证通过」仅证明发件域名认证链路对齐，**不代表邮件正文、链接或附件绝对安全**。
- [ ] **跨平台实机验证尚未完成**：macOS（CommonCrypto / Apple Keychain / Seatbelt 渲染沙箱 / `com.apple.quarantine`）与 Linux（OpenSSL / Secret Service / seccomp 或 Landlock / `user.xdg.origin.url`）尚未在实机完成构建、密钥恢复与工作集验证。

## Goal S7 · 全项目邮件资源消耗预算、依赖供应链审计与发布安全检查（2026-12-17）

- [x] 在 `crates/mail-core/src/parser/budget.rs`（零 `slint` 依赖）建立全链路统一资源消耗预算与 `BudgetReason` / `ImagePixelBudget` / `CssBudget` 模型，消除分散上限与隐蔽无界 DOM/CSS 遍历，并统一接入 `parser.rs`、`parser/{css_urls,media,vector,remote,layout,browser}.rs`、`imap_client/parts.rs` 与 `attachments.rs`：
  - **原始报文与 MIME**：单封原始字节 `64 MiB`（`MAX_RAW_MIME_BYTES`）、MIME 嵌套深度 `16` 层（对齐 `imap_client/parts.rs` `BODYSTRUCTURE` 规划）、总分段 `256` 段、编码嵌套 `2` 层、附件元数据 `128` 项、提取纯文本/可读文本各 `512 KiB`（通过 `mail_parser::MessagePart::text_prefix_bytes` 按需前缀解码，避免巨型段全量解码与冗余 `RcDom` 分配）。
  - **HTML 与 DOM**：HTML 输入 `768 KiB`、通用 DOM 深度 `64` 层（排版 `48` 层）、总节点 `6,000` 个（全链路迭代栈计数熔断，零递归）、锚点文本 `256` 节点 / `32` 层、排版输出 `1 MiB` / `160` 图 / `512` 锚点 / `64` 链接、离线 HTML `11 MiB`、浏览器预览输出 `12 MiB` / 内联经典脚本 `64 KiB`。
  - **CSS**：全邮件样式累计 `128 KiB`、单内联 `style` 属性 `4 KiB`、规则块 `1,000` 条、声明 `6,000` 条、单块/内联声明 `128` 条、嵌套深度 `16` 层、Token `64,000` 个（`cssparser` 词法层同步设定 `set_nested_block_limit(18)`）。
  - **图片与 SVG 累计像素**：保留单图压缩 `2 MiB`、单边 `3072`、单图 `400 万` px、解码器 `32 MiB` 与 SVG `16` 个 / `512×512` 上限，新增全封邮件**累计解码像素总预算 `1,200 万` px**（跨内嵌缩略图、SVG 光栅化与 `SessionPictures` 已授权远程图片共享）。
  - **安全降级与中文提示**：命中结构超限时自动跳过 `ammonia::serialize` 与 Ultralight 渲染进程，降级为有界纯文本并在桌面端 `render_notice` / `budget-notice` 展示明确中文原因；非结构性限制（累计像素/文本截断/附件条目截断）给出克制提示且不破坏正常阅读体验。
- [x] 完成依赖供应链安全政策与漏洞实测审计：新增根级 `deny.toml`（允许常见 OSI 许可证并为 Slint 1.19.1 系列配置明确例外；仅允许 `crates.io-index`；显式禁用 `tauri`/`wry`/`tao`/`webview2-com`/`webkit2gtk`/`cef`/`chromiumoxide`；启用 `yanked = "deny"` 与 `allow-wildcard-paths = true`）。实际安装并在工作区运行 `cargo-audit v0.23.0` 与 `cargo-deny v0.22.3`：首次扫描检出 **8 个真实 CVE/RustSec 漏洞**（`lettre 0.11.24` 含 `RUSTSEC-2026-0665..0669`；`serde_json 1.0.154` 含 `RUSTSEC-2026-0649/0650/0659`）与 **6 个 yanked 包**（`serde`/`serde_core`/`serde_derive 1.0.229`、`sha2 0.11.2`、`owned_ttf_parser 0.25.1`、`pin-project-lite 0.2.18`）；经仅做无破坏**补丁级（x.y.Z）升级**（`lettre = "=0.11.26"`、`serde_json = "=1.0.157"`、`serde = "=1.0.230"`、`sha2 = "=0.11.3"` 及传递补丁刷新，零大版本升级、零新增外部依赖）并在 `deny.toml` 显式记录非安全类的 `chrono 0.4.45` 未维护通告（`RUSTSEC-2026-0543`）后，复扫达成 `cargo audit` **0 漏洞 / 0 yanked** 及 `cargo deny --locked check` 全部通过（`advisories ok, bans ok, licenses ok, sources ok`）。
- [x] 建立 Ultralight SDK `2.0.0-beta.3`（`windows-x64`）第三方二进制与资源清单 `crates/mail-app/ultralight/manifest.json`（记录 `AppCore.dll`、`Ultralight.dll`、`UltralightCore.dll`、`WebCore.dll`、`assets/resources/{icudt67l.dat,cacert.pem}` 与 `license/{EULA.txt,LICENSE.txt,NOTICES.md}` 精确字节数与 SHA-256），升级 `crates/mail-app/ultralight/build.ps1` 支持 `-VerifyOnly` 校验；在 `crates/mail-app/src/backend/css_layout/ultralight/sandbox/integrity.rs` 实现冷启动前基于 `FILE_FLAG_OPEN_REPARSE_POINT` 的无重解析点 SHA-256 完整性校验（热复用期间不重复哈希），缺失或篡改时严格 fail-closed 拒绝启动并返回中文提示；Release 实测冷校验耗时 **83.13 ms**。
- [x] 新增 GitHub Actions 安全工作流 [`.github/workflows/security.yml`](.github/workflows/security.yml)、本地一键发布安全检查脚本 [`scripts/security-release-check.ps1`](scripts/security-release-check.ps1)（兼容 PowerShell 5.1 与 PowerShell 7）及安全架构汇总文档 [`docs/security.md`](docs/security.md)。
- [x] 全量 S1–S7 回归验收与性能复测：
  - `cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`（核心库 **136 通过 / 7 忽略**、`real_mail` **1 忽略**、桌面端 **20 通过 / 3 忽略**，覆盖 40 层/300 段 MIME 炸弹、200 层/20,000 节点 HTML 炸弹、CSS 炸弹、12M 像素预算、Ultralight 单字节篡改拦截与桌面端 HTML 炸弹降级回归）。
  - 真实 `maru-render.exe` 与 Chrome 回归：`real_ultralight_sandboxed_rendering_and_reuse`（Job 峰值提交 **34.04 MiB**）、`aggregate_reply`、`reader_scroll_loads_only_visible_strips` 及 S2 `chrome_preview`（Chrome + Node.js）全部通过。
  - 运行 `./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 1`（60 封样本、818 次采样）：切信中位 **154 ms** / P95 **301 ms**，双进程工作集合计峰值 **78.20 MiB**（主进程 35.40 MiB、辅助进程 44.02 MiB、主进程私有内存峰值 18.52 MiB），清空阅读区后空闲均值 **31.39 MiB**，严格低于 100 MB 目标。
  - 运行 `scripts/security-release-check.ps1`：9 项检查全部 `PASS`（0 失败、0 跳过），Windows Release `mail-app.exe` 体积 **20.09 MiB**，PE `Subsystem=2`（Windows GUI）。

### S7 安全边界与遗留记录

- [ ] `cargo audit` 与 `cargo deny` 仍报告 1 项直接依赖（`chrono 0.4.45`，`RUSTSEC-2026-0543`）与 9 项传递依赖（`bincode 2.0.1`、`pin-utils 0.1.1`、`ttf-parser 0.25.1`、`zbus_names`、`zvariant`、`zvariant_derive`）的 `unmaintained` 维护状态提示；均非安全漏洞，因与 `async-imap`、`i-slint-core`、`zbus` 绑定，留待后续跨大版本维护周期评估。
- [ ] Ultralight 运行时 SHA-256 校验当前覆盖 `windows-x64` 官方 SDK 运行时 DLL 与资源文件（兼容不同 MSVC 本机编译出的 `maru-render.exe`），macOS/Linux 二进制清单与运行时校验待对应平台构建验证后补齐。
- [ ] 资源消耗预算针对解析/渲染/网络层 DoS 进行了有界防护，但若本地缓存数据库已被物理/同权限篡改后直接读取极端超大 `plain_text` 列，仍依赖读取阶段 `prepare_reader_with_budget` 与有界字符串截断兜底。

## Goal S6 · 本地数据隐私保护、SQLite 缓存加密与生命周期清理（2026-12-17）

- [x] 在 `crates/mail-core/src/storage/crypto.rs` 实现标准认证加密 AEAD（AES-256-GCM）透明应用层加密（Windows 使用原生 CNG `bcrypt.dll`，Linux 使用已锁定的 `openssl`，macOS 使用系统 CommonCrypto FFI；仅在 `crates/mail-core/Cargo.toml` 启用已锁定的 `zeroize = "=1.9.2"`、`openssl = "=0.10.82"`（仅 Linux）及 `windows-sys` CNG/安全特性，零重型工具链、零新增外部包，`credentials::Secret` 亦接入 `Zeroize` 析构清零）：256 位随机主密钥（`getrandom`）按规范化数据库路径域分离哈希（`scope_id_for_path`）托管于系统凭据库（`KeyringKeyProvider`，服务名 `Maru.Mail.StorageKey`），测试通过 `MemoryKeyProvider` 完全隔离，绝不触碰用户真实凭据库或 `%LOCALAPPDATA%\Maru`。
- [x] 加密范围完整覆盖 `messages`（`subject`、`sender_name`、`sender_address`、`readable_text`、`plain_text`、`html`、`recipients`、`reply_address`、`message_id_header`、`references_json`、`to_addresses`、`cc_addresses`）、`inline_images`（`label`、`rgba`、`content_id`）、`drafts`（`payload`）、`outbox`（`subject`、`message_id_enc`、`reverse_path`、`recipients`、`mime`、`error`）、`attachments`（`filename`）、`message_auth`（`auth_json`）、`accounts`（`email`、`display_name`）、`account_profiles`（`config`、`oauth`）与 `desktop_values`（`value`）；每条加密记录采用独立随机 96 位 Nonce 并绑定表/列/主键级 AAD（`v1|<table>|<col>|...`），`thread_aliases`、`known_contacts`、`outbox.message_id` 与会话索引键采用主密钥派生的 HMAC-SHA256 盲索引；关键词搜索采用流式游标分批按需解密匹配与零额外克隆解码（`decrypt_str` 直接接管明文缓冲区并在异常时清零），空查询保持 SQLite 索引分页（含单文件夹未读会话筛选）仅解密当页行。
- [x] 实现旧版 v7 明文数据库向 v8 加密库的单事务分批（`messages` 200 行/批、`inline_images` 100 行/批）原子迁移（`unlock_or_migrate`）及 `VACUUM` + `PRAGMA wal_checkpoint(TRUNCATE)` 残留页擦除，彻底清除旧明文与 WAL；对已加密 v8 库在 `initialize` 阶段保持只读直通，确保密钥验证通过前零写入/零缓存驱逐，严格区分未迁移库、密钥缺失（`StorageError::MissingKey`）与密钥校验/篡改失败（`StorageError::KeyMismatch` / `DecryptionFailed`），遇缺失或校验失败绝不静默覆盖或清空原有数据，在状态栏与阅读区返回明确中文提示与安全重置指引。
- [x] 在 `crates/mail-core/src/storage/permissions.rs` 与 `storage.rs` 加固本地数据目录与文件安全：Windows 下拒绝目录联接/重解析点（`FILE_FLAG_OPEN_REPARSE_POINT`）并为数据目录、`mail.sqlite`、`mail.sqlite-wal`、`mail.sqlite-shm`、`oauth-locks` 及 `instance.lock` / `instance.endpoint` 设置受保护 DACL（仅授予当前用户 SID 与 `SYSTEM`，阻断 `Users`/`Everyone` 继承读取，无需管理员权限），Unix 下强制目录 `0700` 与文件 `0600`；启用 `PRAGMA secure_delete = ON` 与 `PRAGMA temp_store = MEMORY` 消除系统 `%TEMP%` 临时表落盘与页释放残留；强化 `remove_account` 级联清理、`cache_usage` 校正、`VACUUM` + WAL 截断与孤立 OAuth 锁文件移除；完成全仓库日志与临时文件隐私审计，确认无密码、Token、主密钥、邮件主题/正文或收发邮箱泄露。
- [x] 实现本地缓存保留期限与一键安全清除缓存：在 `storage/cache.rs` 新增按天数保留策略（`MARU_CACHE_DAYS` 环境变量或 `desktop_values` 持久化，支持不限 / 7 / 30 / 90 / 180 天），启动与后台空闲周期在单事务内原子清理超期离线正文与内嵌缩略图并保留账号、草稿与发件箱；新增 `Storage::clear_local_cache`（异步 Worker 执行，事务清除可重新同步的邮件头/正文/HTML/缩略图/文件夹/附件元数据/认证轨迹/联系人/同步游标后执行 `VACUUM` + WAL 截断与重固权限，完整保留账号配置、系统凭据、加密密钥、草稿与发件箱队列），并在左栏增加克制的「本地缓存与隐私」弹窗与二次确认清除弹窗（默认取消焦点）。
- [x] 通过 `cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`（核心库 126 通过/7 忽略、`real_mail` 1 忽略、桌面端 19 通过/3 忽略）及 `real_ultralight_sandboxed_rendering_and_reuse` / `aggregate_reply`（启用真实 `maru-render.exe`，Job 峰值提交 34.00 MiB）回归验证。核心库 S6 专项测试实际扫描 `mail.sqlite`、`mail.sqlite-wal`、`mail.sqlite-shm` 原始二进制字节验证明文哨兵零出现，并覆盖随机 Nonce、AAD 防篡改、缺失/错误密钥零写入保护、v7 平滑迁移与回滚、单文件夹未读会话筛选、Windows 真实 DACL 与 Junction 拒绝、`remove_account` 擦除、保留期限与一键清除；桌面端集成测试覆盖保留期限切换、取消清除与确认清除及磁盘零明文扫描。
- [x] 性能与内存实测：万封加密基准 `mailbox_10000`（Windows Release，10,000 封、每页 80 条、21 轮）首屏中位 0.416 ms / P95 0.586 ms（原 0.300 / 0.505 ms）、末页中位 0.842 ms / P95 1.289 ms（原 0.788 / 1.336 ms）、流式解密关键词检索中位 11.578 ms / P95 15.511 ms（原 SQLite LIKE 2.356 / 3.881 ms，远低于 250 ms 上限）、会话聚合中位 1.292 ms / P95 1.426 ms（原 0.977 / 1.587 ms）。运行 `./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 1`（60 封样本、736 次采样）：切信中位 153 ms / P95 249 ms，双进程工作集合计峰值 78.08 MiB（主进程 35.38 MiB、辅助进程 43.80 MiB、主进程私有内存峰值 17.80 MiB），清空阅读区后空闲均值 31.52 MiB，严格低于 100 MB 目标。

### S6 安全边界与遗留记录

- [ ] 本地加密主要防御离线文件窃取、磁盘/备份泄露与低权限账户或沙箱进程读取，无法完全防御已获得当前用户完整权限且正在运行、可直接访问系统凭据库（Windows Credential Manager / Keychain / Secret Service）或读取进程内存的恶意程序。
- [ ] `accounts.id`（用于关联凭据库条目）及关系/时间戳整型列（`uid`、`date`、`seen`、`starred`、`folders.display_name`/`remote_name`、`attachments.mime_type`/`size_bytes`）保持未加密以维持索引与 S1 凭据绑定兼容；盲索引（HMAC-SHA256）对同一精确 `Message-ID` / 标准化主题 / 已发联系人保留等值可关联性。
- [ ] macOS（CommonCrypto FFI + `0700`/`0600`）与 Linux（OpenSSL AES-256-GCM + `0700`/`0600`）已编写并通过交叉检查逻辑核对，但本次仅在 Windows 11 x64 完成实机运行、真实 DACL 验证、万封基准与工作集采样，macOS/Linux 实机运行与原生凭据库解锁仍待验证。

## Goal S5 · 反钓鱼保护、发件人身份核验与外部链接安全加固（2026-12-16）

- [x] 在 `mail-core` 建立独立纯 Rust 模块 `security/`（`security.rs`、`security/domain.rs`、`security/sender.rs`、`security/auth.rs`、`security/links.rs`，零 `slint` 依赖，零联网查询，未新增任何 Cargo 依赖）：统一实现显示文本/邮箱地址/主题的 BiDi 方向控制与隐藏字符净化（对齐 S4 的 `U+061C`、`U+200B..=U+200F`、`U+202A..=U+202E`、`U+2060..=U+2064`、`U+2066..=U+2069`、`U+FEFF`、`U+00AD`、`U+034F` 与控制字符过滤）、纯 Rust RFC 3492 Punycode 解码与同形字符（Cyrillic/Greek 混合脚本及全拉丁外观 confusable）检测、显示名冒充邮箱检测及 `Reply-To` 一致性核验。
- [x] 阅读区头部默认同时显示净化后的发件人名称与真实邮箱地址（`显示名 <real@example.com>`，IDN 附带规范 `xn--...` 域名，显示名与邮箱相同时自动去重）；当存在显示名冒充邮箱、`Reply-To` 不一致（区分同域不同地址与跨域）或主题/发件人含 BiDi 控制符时，在发件人下方展示克制的中文安全提示条；正常无风险邮件保持干净界面，回复草稿存在 `Reply-To` 不一致时在写信框收件人下方同步提示实际回复地址。
- [x] 实现保守防伪造的 `Authentication-Results` 边界解析（RFC 8601）：在 `parse_mail` 时按文档自顶向下顺序抽取最多 16 条 `Received` 与 `Authentication-Results` 轨迹并存入 SQLite 增量表 `message_auth`（保持 `PRAGMA user_version = 7`，旧版缓存零丢失平滑升级）；评估时通过账号预设与非 IP/非回环 IMAP 主机建立 `TrustBoundary`，遇到外部或不可信 `Received` 跳点立即截断，绝不被底层伪造的 `pass` 头部欺骗；无法确定来源可信时保守归类为未核验（不展示绿色背书），同时核对 DMARC/DKIM/SPF 失败与 `header.from` 对齐异常。
- [x] 实现外部链接深度反钓鱼保护（原生阅读与 S2 浏览器预览共享同一套 `MailLink` 分析）：`parser/media.rs::html_anchors` 抽取并净化 `<a>` 可见文本，合并重复 URL 时保留欺骗文本与最高风险等级；检测显示文字域名与实际主机名不一致（兼容 `www.` 及可信子域，严防 `bank.com.evil.example` 前缀冒充与共享托管后缀）、Unicode 同形仿冒与 Punycode、IPv4/IPv6 字面量、明文 HTTP、非标准端口、异常子域及文本 BiDi 隐藏字符，继续拦截 `userinfo` 与非 HTTP(S) 危险协议；`reader.slint` 在鼠标悬停正文链接时实时在阅读区底部显示真实目标域名与风险标识，原生 `LinkDialog`（`modal == 5`）与 `browser_preview.html` 确认弹窗同步展示对比信息、规范 Punycode 域名及中文风险原因（存在风险时默认推荐取消），并在切信/切账号时自动清除待确认状态与悬停预览。
- [x] 与 S4 高风险附件提示联动：新增按账号严格隔离的本地往来表 `known_contacts`（在发信入队 `delivery.rs` 与缓存已发送邮件 `save_body` 时记录收件人，并兼容读取历史已发送邮件与本地账号自身地址，零跨账号泄露与零网络请求）；当陌生发件人或存在发件人仿冒/跨域回复/认证失败的邮件触发 S4 `AttachmentConfirmDialog` 时，叠加醒目的 `发件人风险提示`，保持 S4 原有附件风险分级与 Windows MOTW 逻辑完好无损。
- [x] 通过 `cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`（核心库 114 通过/7 忽略、`real_mail` 1 忽略、桌面端 19 通过/3 忽略），以及 S2 `chrome_preview`（Chrome + Node.js 通过）与 S3 `real_ultralight_sandboxed_rendering_and_reuse`（`maru-render.exe` 实测通过，Job 峰值提交 33.97 MiB）回归验证。

### S5 安全边界与遗留记录

- [ ] 邮件认证头信任模型依赖邮箱服务商自身在收信边界正确写入并保持 `Authentication-Results` 位于外部 `Received` 跳点之上，且使用本地静态服务商/IMAP 主机后缀白名单；若本地测试或自定义代理使用 IP/`localhost` 或未知中继域名，会保守显示为未核验。客户端不自行发起外部 DNS/DKIM 公钥查询，也不接入外部黑名单服务。
- [ ] 同形字符检测覆盖混合脚本及拉丁外观高危 Cyrillic/Greek 集合、控制/BiDi 字符与常见仿冒子域形态，但在纯同一非拉丁脚本内部变体、长短链重定向目标或纯图形按钮伪装链接上仍存在离线静态分析边界。
- [ ] 本地已知联系人仅基于当前账号在本地已发送/发件箱缓存的往来收件人，未缓存历史已发送邮件或首次在新设备使用时的旧联系人仍会谨慎提示为本地无往来记录的陌生发件人；未新增联网通讯录同步。

## Goal S4 · 附件安全加固与 Windows 系统安全机制集成（2026-12-16）

- [x] 在 `mail-core` 建立独立纯 Rust 模块 `attachments/risk.rs`（零 `slint` 依赖）：实现 `AttachmentAssessment` 风险分级（常规 `Normal`、压缩包/容器镜像 `Archive`、含宏文档 `Macro`、高危可执行/脚本/快捷方式 `High`），覆盖常见大小写混合扩展名、双重扩展名伪装（如 `invoice.pdf.exe`、`invoice.pdf.zip`）、扩展名前连续空白/点号填充（如 `report.pdf          .scr`、`doc..exe`）、MIME 与扩展名冲突（如 `application/pdf` + `payload.exe`，忽略通用 `application/octet-stream`）、以及路径/保留名/截断改写提示。
- [x] 强化 `safe_filename` 与新增 `display_filename`：除控制字符与 Windows 非法字符外，统一替换并拦截 `U+061C`、`U+200B..=U+200F`、`U+202A..=U+202E`（含 RLO）、`U+2060`、`U+2066..=U+2069`、`U+FEFF` 等隐藏/方向控制字符，确保落盘文件名、阅读列表与转发草稿列表彻底免疫视觉方向伪装，且不误伤正常中文/日文/英文文件名与常规写信/转发流程。
- [x] 在 `attachments/origin.rs`、`attachments.rs` 与 `sync.rs` 统一整封 MIME 保存（`save_checked`/`save_as_checked`）和分段流式 IMAP 下载保存（`persist_checked`/`persist_as_checked`）两条写入路径，所有通过 Maru 保存的附件一律经过目标目录/路径/重解析点校验与 Windows 来源标记流程，禁止直接执行附件。
- [x] Windows 上实现防暴露顺序与 `IAttachmentExecute` 集成：通过已锁定的 `windows-sys = "=0.61.2"`（启用 `Win32_Foundation`、`Win32_Storage_FileSystem`、`Win32_System_SystemServices`、`Win32_System_Com_Urlmon`，未改动 `Cargo.lock`）检查目标卷 `FILE_NAMED_STREAMS` 特性；在 NTFS 等支持备用数据流的卷上，于 `persist_noclobber` 原子重命名之前先向临时文件写入 `Zone.Identifier`（`[ZoneTransfer]\r\nZoneId=3`），消除无标记暴露时间窗。随后在专用 STA COM 阻塞线程（妥善处理 `RPC_E_CHANGED_MODE` 时自动派生独立 `maru-motw` 线程并成对 `CoInitializeEx`/`CoUninitialize`）调用 `CLSID_AttachmentServices` 的 `SetClientGuid`、`SetClientTitle`、`SetFileName`、`SetLocalPath`、`SetSource("about:internet")` 与 `Save()`（严禁调用 `Execute()`）。系统策略或防病毒服务拦截/静默清除文件时自动清理残留并返回中文拦截提示；支持 ADS 但未保留 `Zone.Identifier` 时在核验文件存在后兜底补写 `ZoneId=3`；不支持 ADS 的卷（如 FAT32/exFAT）跳过流写入并在状态栏提示。
- [x] 桌面端阅读区（`reader.slint`、`dialogs.slint`、`types.slint`、`shared.slint`、`app-window.slint`、`backend.rs`、`files.rs`、`main.rs`）展示已净化的附件名称与克制的中文风险标签（「高风险」「文件名异常」「含宏文档」「压缩包」「容器镜像」）；点击高风险、含宏、压缩包/镜像或文件名异常附件时先弹出安全确认对话框（展示完整无伪装文件名、突出真实扩展名、声明 MIME 与大小、具体风险原因及“Maru 不会运行附件；保存后请勿轻易运行，请先核实发件人身份”提示，默认取消焦点），常规低风险附件直接进入保存对话框，且在切信、切账号或关闭阅读区时自动清除待确认状态。
- [x] 通过 `cargo fmt --all -- --check`、`cargo check -p mail-core --no-default-features --features mail-protocols --locked`、`cargo clippy --workspace -- -D warnings` 及 `cargo test --workspace --locked`（核心库 95 通过/7 忽略，桌面端 19 通过/3 忽略）：覆盖 `risk.rs` 分级与伪装检测、`origin.rs` Mock 策略拦截/静默删除/非 NTFS 分支、Windows NTFS 两条保存路径实测读回 `<path>:Zone.Identifier`（确认含 `[ZoneTransfer]` 与 `ZoneId=3` 且无邮件隐私信息）、多线程及 `COINIT_MULTITHREADED` (`RPC_E_CHANGED_MODE`) 并发调用、`session_tests` 流式下载 MOTW 实测，以及桌面端 Slint 列表净化/风险标签/确认弹窗/切信切账号自动关闭回归。

### S4 安全边界与遗留记录

- [ ] 本次仅在 Windows 11 NTFS 实机环境验证了 `Zone.Identifier` 写入读回与 `IAttachmentExecute::Save()` 集成；非 NTFS 文件系统（如 FAT32/exFAT）及组策略拒绝/防病毒拦截分支通过 `AttachmentSecurityBackend` 单元测试模拟验证，尚未在物理 FAT32 卷或触发真实 AV 隔离下实机复测。
- [ ] macOS（`com.apple.quarantine`）与 Linux（`user.xdg.origin.url` 等扩展属性）尚未实施系统来源标记，非 Windows 平台返回 `OriginMark::NotApplicable`，但跨平台风险分级、欺骗文件名净化与保存前确认交互均一致生效。

## Goal S3 · Ultralight 渲染进程操作系统级沙箱与隔离加固（2026-12-16）

- [x] Windows 原生渲染进程改由专用零能力 AppContainer（`Maru.Ultralight.Renderer.v1`，0 项能力，幂等创建或派生 SID）配合 `CreateProcessW`、`STARTUPINFOEXW` 与 `CREATE_SUSPENDED` 启动；在主线程恢复前绑定 Windows Job Object（`KILL_ON_JOB_CLOSE`、`ActiveProcessLimit = 1`、384 MiB 进程与作业提交内存上限、`DIE_ON_UNHANDLED_EXCEPTION` 及禁止读写剪贴板/切换桌面/访问外部窗口句柄/全局原子表/修改显示和系统参数的 UI 限制）。
- [x] 启用显式句柄白名单（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 仅传递 stdin 读端、stdout 写端与 `\\.\NUL` stderr）、受限子进程策略（`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY = RESTRICTED`）和进程缓解策略（DEP、强制重定位、堆损坏终止、Bottom-Up/High-Entropy ASLR、严格句柄检查、禁用扩展点、禁止动态代码 `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`、禁止远程/低完整性镜像加载、优先 System32）。实测采用 `DETACHED_PROCESS`（替代 `CREATE_NO_WINDOW`）可避免为控制台子系统辅助进程派生 `conhost.exe` 而触发 `0xC0000142`，并用空 `lpDesktop` 避免继承受限桌面 DACL。
- [x] 构造最小环境块：实测 Windows `BasepCreateLowBox` 要求 `lpEnvironment` 中存在 `LOCALAPPDATA` 键（否则返回 `ERROR_ENVVAR_NOT_FOUND` / 203），因此仅传入空值 `LOCALAPPDATA=`（由内核隔离映射到独立 `Packages\maru.ultralight.renderer.v1\AC`）及 `SystemDrive`、`SystemRoot`、`WINDIR`，彻底阻断 `MARU_GOOGLE_CLIENT_SECRET`、`MAIL_PASS`、`MARU_DATA_DIR`、`USERPROFILE` 等父进程变量泄露。
- [x] 为便携版与构建输出目录实现无管理员、防重解析点（`FILE_FLAG_OPEN_REPARSE_POINT` 核验）的最小只读/执行 ACL：仅向 `ultralight/` 目录、`maru-render.exe`、同级 `*.dll` 及 `assets/resources/{icudt67l.dat,cacert.pem}` 授予非继承 `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`，不修改父目录、用户目录或数据目录。`C:\Windows\Fonts` 默认对 `ALL APPLICATION PACKAGES` 开放只读执行，实测 DirectWrite 与 `reader.cpp` 的 `MappedFonts` 在 AppContainer 内正常排版，`reader.cpp` 保持二进制协议兼容未做改动。
- [x] 严格遵循 Fail-Closed 原则与 IPC 宿主防御：Windows 沙箱初始化、ACL、Job Object 或启动失败时严禁回退为非沙箱 `Command::new()`，自动清理句柄并返回文本阅读提示（“Ultralight 安全沙箱启动失败，已显示邮件文本。”）；强化 `ultralight.rs` 输入输出边界校验（`checked_mul`、非有限/非正坐标拒收、严格 `read_trailer` 区分 0 字节 EOF 与截断/垃圾尾字节），取消或超时通过 `TerminateJobObject` + `CancelIoEx` 立即解阻塞并 `join` I/O 线程，消除写死锁与线程泄漏。保持热复用（最多 16 帧、空闲 3 秒释放、2 MiB / 3 Mi 像素上限）。
- [x] 非 Windows（macOS/Linux）实现清晰分离在 `sandbox/unix.rs`（清空环境变量、`stderr` 重定向空设备、拒绝符号链接辅助程序与目录），未引入额外第三方依赖，`mail-core` 与 `Cargo.lock` 均未改动。
- [x] 通过真实 Windows 沙箱越界探针（`css_layout` 11 项默认测试全部通过）：实测验证 `TokenIsAppContainer == 1`、`Capabilities == 0`、读取模拟 `mail.sqlite` 返回 `ERROR_ACCESS_DENIED (5)`、连接 `127.0.0.1` 回环被拒且监听收到 0 连接、派生孙进程被拒、敏感环境变量不可见、父进程可继承文件句柄未继承（触发 `STATUS_INVALID_HANDLE`）、450 MiB 内存分配被 384 MiB 作业上限拦截、目录联接（Junction）fail-closed、恶意畸形帧/洪水/卡死取消无孤儿残留。
- [x] 通过真实 `target/release/ultralight/maru-render.exe` 实测：`real_ultralight_sandboxed_rendering_and_reuse`（含 `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`、中文多字重字体、表格、内嵌 PNG、外链区域、1.25x DPI、10,345 物理像素长页与热复用，Job 峰值提交内存 34.40 MiB）、`aggregate_reply`（2.54 s）、`reader_scroll_loads`、`cargo fmt --all -- --check`、`cargo clippy --workspace -- -D warnings` 及 `cargo test --workspace --locked`（桌面端 19 通过/3 忽略，核心库 87 通过/7 忽略）。运行 `./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 1`（补充 2 处 PowerShell 5.1 进程句柄与尾行兼容修复）：60 帧中位耗时 152 ms、P95 为 226 ms，双进程合计工作集峰值 76.66 MiB（主进程 34.47 MiB、辅助进程 43.93 MiB，低于 100 MB 红线，对比此前基线 75.79 MiB），阅读清空后空闲均值 30.30 MiB，观察到 4 个辅助进程且末进程空闲约 2,971 ms 退出。

### S3 安全边界与遗留记录

- [ ] `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` 在当前 Ultralight 2.0.0-beta.3（无 JS 模式）与上述 60 封合成样本、长页及中文多字重字体下工作正常；若后续升级 SDK 或特定渲染路径触发动态代码分配，需重新评估该缓解位。用户级自定义字体若所在目录无 `ALL APPLICATION PACKAGES` / AppContainer 读权限，将由 DirectWrite 回退系统字体。
- [ ] `maru-render.exe` 仍在会话默认桌面连接（由 Job Object UI 限制隔离剪贴板、句柄、全局原子与桌面切换），并非独立 WindowStation/Desktop。macOS（Seatbelt）与 Linux（seccomp / Landlock / user namespace）内核级渲染沙箱尚未实施与实机验证，当前仅提供环境变量清空与符号链接拦截。

## Goal S2 · 浏览器原版预览安全加固与远程资源访问策略统一（2026-12-16）

- [x] 旧版浏览器直连 HTTP/HTTPS 图片、脚本模式恢复原始 HTML、临时文件保留三份正文的问题已处理。缓存邮件仍从选中账号读取，后台阻塞任务用 html5ever、原生排版资源索引和 ammonia 生成静态正文。过滤主动内容、内联事件及高风险 CSS，保留表格、图片、可支持的排版。外链在父页单列，确认后打开，正文没有跳转权限。超出排版输入限制时回退到受限长度的阅读文本。
- [x] 为保留预览页内分别确认、一次启用和撤销，使用临时 IPv4 回环监听。每实例仅保留一个当前入口，随机端口、256 位随机 URL 片段、独立 CSP nonce，最长 5 分钟。GET 只发固定控制页。读取正文、取内联脚本、请求图片均为固定 POST，核验 Host、Origin、随机请求头及可用的 Fetch Metadata，拒绝请求体和任意路径。串行处理，限制头部、超时和响应体（12 MiB）。无 CORS、文件读取或传入下载地址的接口。换信、换账号、重新打开、退出和超时会撤销旧入口。
- [x] 原生与浏览器各自确认后共用当前阅读会话的 SessionPictures。普通图片、CSS 背景、picture 与 srcset 经过相同校验。仅 HTTPS 443，拒绝用户信息、本地主机及非公网目标，核验解析结果、系统 TLS 证书和主机名，禁用代理与自动重定向，手动逐跳复核最多 3 次。保留 198.18.0.0/15 虚拟 DNS 兼容，仅限合格域名解析结果，拒绝字面地址，依赖受信任的本地隧道和证书体系。
- [x] 每次阅读最多 6 个不同图片地址，单图 2 MiB，累计 6 MiB 图片响应正文，失败读取也扣减。连接和单次读限 3 秒，单请求最多 4 秒，整批 12 秒。请求、读块、解码前检查会话，浏览器中止请求时检查连接。限边长 3072、400 万像素、解码器分配 32 MiB，降采样至 512×320 以内，浏览器只接收重编码 PNG。已验证像素按会话复用，无跨邮件授权或磁盘图片缓存。
- [x] 父页与不透明源 srcdoc 框架分别设置默认拒绝的 CSP。父页只允许 nonce 脚本及同源通信。正文默认空 sandbox，确认脚本后仅 allow-scripts。固定引导程序在框架内启动 Blob Worker，只交付最多 64 KiB 的内联经典脚本，输出限 8192 个 UTF-16 单元的纯文本。正文禁止联网、子框架、表单、对象、字体、音视频、远程脚本。关闭时替换框架，刷新和恢复历史页面时重置授权。
- [x] 移除 HtmlExports 的 HTML 与内联图片临时文件写入及未使用的直连导出接口，单独打开内联缩略图也使用浏览器。新预览在磁盘上的文件数量和字节数均为零，无需目录扫描、跨实例文件锁或下次启动回收。旧版共享临时目录文件无法可靠证明归属，不按名称删除。Base64 仅用于 PNG 传输。
- [x] Windows 上通过两个 crate 的增量检查、`cargo fmt --all -- --check`、`cargo clippy --workspace -- -D warnings`、`cargo test --workspace --locked`。已修复 S1 记录的浏览器启动和离线像素转换三处 Clippy 警告。桌面端 13 项、核心库 87 项通过，0 失败、10 默认忽略。覆盖 S1 绑定与认证、下载预算与重定向、路由鉴权、模拟像素、并行实例、撤销、跳过析构退出及无关文件保护。未使用真实邮件、凭据或第三方测试服务器。
- [x] 单独运行 `cargo test --locked -p mail-core --lib chrome_preview -- --ignored --nocapture`，Windows Chrome 158.0.8127.108 无头模式和 Node.js 26 通过。使用隔离配置、合成邮件和本地探针，检查取消、仅脚本、仅图片、全部启用、跨源 DOM 隔离、关闭销毁、刷新重置、无重复下载，实际观察 Worker 纯文本输出及 fetch、importScripts 被拒绝，探针未收到连接。未新增运行时依赖。

### S2 安全边界与遗留记录

- [ ] 限时 Worker 约 2 秒后终止，不兼容依赖 DOM、事件处理器、模块和外部脚本的邮件。部分含 @ 规则、转义或注释的 CSS 会丢失。脚本仍可能欺骗用户、占用 CPU 和内存，定时器不构成硬资源隔离。浏览器实测仅覆盖上述路径，不能保证任意浏览器绝对断网。
- [ ] 预览链接包含短期访问能力，请勿转发。浏览器历史、扩展、系统进程参数或本机恶意进程可能接触该标识。撤销无法收回已交付给浏览器的内容。阻塞网络操作可能等到返回或超时才停止。仍需复测特殊 DNS、真实 TLS、代理环境、多浏览器、系统默认浏览器启动及 macOS/Linux。
- [ ] 检查大邮件及频繁切换时的 Windows 工作集。按需开启一个短期监听线程，保留有界排版数据和已授权像素，序列化、清洗和 PNG 编码仍有瞬时开销。未实测 100 MB 目标。

## Goal S1 · 账号凭据安全加固与服务器信任绑定（2026-12-16）

- [x] 系统凭据库按账号保存绑定与密码或 OAuth2 令牌。绑定覆盖稳定 ID、邮箱、两套认证用户名、主机、端口、实际 TLS 模式、认证方式与 OAuth2 服务商。刷新前另校验 Client ID，保留 PKCE S256、state 和协议主机白名单。
- [x] 测试连接、保存、启动、切换账号、自动与手动同步、SMTP 和发件箱重试统一校验。活动账号副本仅用于选取 ID，切换时避免覆盖更新过的配置。重新授权后停用旧 IMAP 队列与缓存连接。
- [x] 旧账号保留 ID、缓存、草稿和发件箱。无绑定或绑定不匹配时显示“需要重新授权”，暂停该账号的待投递任务。用户核对服务器后重新输入授权码并测试保存，或在浏览器重新授权。显示名和已发送留底不参与绑定。
- [x] OAuth2 交换结果先暂存于内存。账号文件锁保护凭据库双分区切换与 SQLite 保存，数据库提交失败时恢复原索引。提交后清理旧分块与旧版密码条目，删除账号时清扫两个分区。
- [x] Windows 上通过 `cargo check -p mail-core`、`cargo check -p mail-app`、`cargo fmt --all -- --check`、`cargo test --workspace --locked`。桌面端 13 项、核心库 83 项通过，0 项失败，9 项默认忽略。使用内存凭据库、隔离 SQLite、回环 OAuth2 与模拟 IMAP/SMTP，覆盖敏感字段变化、跨账号、重试、令牌刷新、重新认证、删除与提交失败回滚。未使用真实邮箱或执行原生凭据库测试。

### S1 遗留记录

- [ ] 独立处理严格 Clippy 历史警告。`cargo clippy --workspace -- -D warnings` 在未改动的 `parser/browser_launch.rs:48`（重复转换）、`parser/layout.rs:83`（固定分块）和 `:85`（手动检查除法）失败。普通工作区 Clippy 仅报告上述三处。
- [ ] 用隔离系统账号复测三平台原生凭据库、升级、进程异常退出与多实例并发。系统凭据库和 SQLite 无法跨库原子提交，断电或回滚失败可能需要再次授权，清理失败可能残留旧分块。绑定不匹配时拒绝复用。已建立的其他进程会话不能由当前实例撤销。
- [ ] 复测多账号冷启动和常驻内存。启动检查增加每账号凭据库读取，未新增依赖，未实测 Windows 工作集及 macOS/Linux 行为。

### 2026-12-16 · 项目文档

- [x] README 顶部使用 1024 × 1024 的「丸」字定稿，居中显示为 200 × 200，项目名另起一行居中。

- [x] 重写 [项目首页](README.md)，按首次登录和日常使用组织内容。构建、配置、测试与打包说明移至[技术指南](docs/guide.md)。已逐段复核首页文案、界面按钮名称和快捷键。

## M0 · 原生桌面骨架

- [x] 建立 Cargo Workspace，将领域库与 Slint 可执行程序分开。
- [x] 在根清单固定直接依赖版本，用 `Cargo.lock` 固定传递依赖。
- [x] 为三种桌面平台选择原生凭据库后端，配置 bundled SQLite 和 TLS 收发信依赖。
- [x] 建立账号、文件夹、邮件摘要、详情、附件元数据和同步状态模型。
- [x] 建立类型化命令、事件与错误，窗口回调只发送命令。
- [x] 强制 Fluent 样式，使用跟随系统的配色和虚拟化邮件列表。
- [x] 接入本地示例邮箱，支持切换文件夹、按发件人或主题筛选、按稳定 ID 打开正文。
- [x] 配置 tracing、Windows 发布版 GUI 子系统和本地文件忽略规则。
- [x] 通过 Windows 工作区验收，实测发布版窗口、后台往返与关闭退出。

M0 的三栏示例已在 M3 接入真实邮箱。`mail-core` 默认启用包含协议、解析与存储的 `mail-services`。

## M1 · 协议最小闭环

- [x] 按账户和 IMAP／SMTP 服务封装 keyring 存取与删除，提供内存实现和分类错误。
- [x] 独立 Tokio Worker 验证 IMAP TLS／STARTTLS 连接和认证，处理超时及关闭会话。
- [x] 归一化文件夹类型，保留 IMAP 线上的原始名称和分隔符。
- [x] 拉取最近 N 封邮件的头部、UID、已读和星标，按 UID 拉取完整原文。
- [x] 通过 SMTP TLS／STARTTLS 提交带 To、Cc 及可选 In-Reply-To 的纯文本邮件。
- [x] 跑通离线测试和 Clippy，提供默认忽略的真实收发集成测试。

在项目根目录的 `.env` 填写 `MAIL_IMAP_HOST`、`MAIL_SMTP_HOST`、`MAIL_USER`、`MAIL_PASS`，然后运行以下命令。测试向自己发送一封邮件，再通过 IMAP 验证该邮件的主题和原文。

```powershell
cargo test -p mail-core --test real_mail real_mail_round_trip -- --ignored --exact
```

默认使用隐式 TLS，IMAP 端口 993，SMTP 端口 465。将 `MAIL_IMAP_TLS` 或 `MAIL_SMTP_TLS` 设为 `starttls` 时，对应默认端口为 143 或 587。可用 `MAIL_IMAP_PORT`、`MAIL_SMTP_PORT` 覆盖端口，用 `MAIL_ADDRESS` 指定与登录名不同的邮箱地址。使用 XOAUTH2 时，将对应的 `MAIL_IMAP_AUTH` 或 `MAIL_SMTP_AUTH` 设为 `xoauth2`，在 `MAIL_PASS` 提供当前有效的访问令牌。测试进程仅读取根目录 `.env` 中的配置项。

## M2 · MIME 解析、安全 HTML 与离线缓存

- [x] 用 mail-parser 解码邮件头、纯文本、HTML 与附件元数据，保留附件内容索引。
- [x] 优先使用纯文本，HTML 降级保留段落、标题、引用与链接 URL。
- [x] 用 ammonia 和内容安全策略生成独立浏览器文档，默认阻止远程图片，退出时清理临时文件。
- [x] 建立 SQLite 初始迁移、WAL、外键及列表索引，提供本地分页与关键词搜索。
- [x] 独立 SQLite Worker 串行访问数据库，核验账号隔离、重启恢复和事务失败回滚。
- [x] 首次获取最多 100 封邮件头。后续按 UID 增量获取新邮件头并同步已缓存邮件的已读与星标。
- [x] 原子提交邮件、标志与游标，在 UIDVALIDITY 改变时重建文件夹缓存。
- [x] 按需下载、解析并缓存正文和附件元数据，再次打开时直接读取本地缓存。
- [x] 用本地 EML 样例、模拟 IMAP 和实际 SQLite 文件验证解析、消毒、同步及重复写入。

## M3 · 原生桌面、阅读与发信

- [x] 拆分 Fluent 三栏与对话框，支持文件夹徽标、主题切换、本地分页、实时搜索及未读筛选。
- [x] 测试 IMAP 与 SMTP 连接，使用系统凭据库保存授权码，通过 SQLite 恢复非敏感配置。
- [x] 启动时先显示 SQLite 缓存，再后台发现文件夹并增量同步当前文件夹，退出时停止桌面后台任务。
- [x] 显示可滚动、可选择的正文和附件列表，用系统浏览器查看消毒后的原版，退出时清理临时文件。
- [x] 由 IMAP 执行已读状态更新与按 UID 删除，在服务器应答后更新缓存。
- [x] 提供安全附件保存接口，覆盖路径穿越、保留名及重名，桌面阅读区展示附件信息。
- [x] 接入写信与回复编辑器，持久化本地草稿并恢复，发送中禁用编辑和重复提交。
- [x] 用 TLS 投递并区分失败与投递结果未知，保留需要用户确认的草稿。

从项目根目录执行 `cargo run --locked -p mail-app`。首次打开时选择「添加邮箱账号」，填写邮箱、IMAP/SMTP 主机及端口、应用密码或授权码。按提供商要求选择 STARTTLS，测试收发连接通过后选择「保存账号」。在收件箱打开含 HTML 的邮件可检查阅读、浏览器原版与回复。可用 `MARU_DATA_DIR` 指定隔离的本地数据目录，Windows 默认将 SQLite 缓存放在 `%LOCALAPPDATA%\Maru`。

## M4 · 附件、自动同步与轻量发布

### 2026-12-15 · 第一阶段性能优化

- [x] 将未读查询拆成显式条件，用仅包含未读行的文件夹、日期、UID 联合索引兼顾分页和角标。首次打开旧缓存时在事务中替换原索引，保留 v7 格式。验证已读排除、分页、搜索、会话、跨账号隔离及重复初始化。
- [x] IMAP 文件夹发现结果整批交给 SQLite 工作线程，用一次事务和一条预编译语句写入。测试确认冲突时不留下部分更新，正常重命名保留 UID 和版本游标。
- [x] 只读原始邮件请求监听接收端关闭，取消后丢弃当前连接和不完整数据。模拟测试覆盖 STARTTLS 等待期间切信、下一条请求继续执行、正文只收到部分数据时取消。写操作仍按原流程等待完成。
- [x] 调整窗口大小和 DPI 时共享当前邮件的离线 HTML。仅缓存含已编码 PNG 且不超过 512 KiB 的页面，主题、正文或图片来源变化后重新生成。关闭阅读、挂起或切换邮件释放缓存。单测验证命中时复用同一缓冲区、撤销图片后返回占位及超限回退。
- [x] 新增 `cargo test -p mail-core --locked sparse_unread_and_folders -- --ignored --nocapture`。Windows 调试构建、临时 SQLite 数据库。10 万封中 200 封未读，取最新 81 条共 21 轮，中位耗时由 20.717 ms 降至 0.418 ms。200 个文件夹写入共 5 轮，中位耗时由 10.688 ms 降至 0.542 ms。测量不含网络和 UI 绘制。
- [x] 工作区检查、79 项默认测试、真实 Ultralight 集成和独立滚动测试通过。用 Windows 旧版 Release 在隔离目录创建 v7 数据库，新版打开后已替换未读索引，版本仍为 7，SQLite quick_check 返回 ok，程序正常退出。
- [ ] 后续用真实大邮箱验证首次索引创建时间、弱网切信体验和高分辨率图片重排。

### 2026-12-15 · 第二阶段网络与同步

- [x] 复用每个 IMAP 客户端的已认证只读连接。交互与后台队列各保留至多一条，空闲 45 秒退出。连接检查、修改状态、移动、删除和已发送留底使用独立的新连接，连接层不自动重放写操作。
- [x] 交互优先。后台扫描等待网络时，正文下载和用户操作可独立推进。切换文件夹取消旧的只读同步并优先同步当前文件夹。修改当前账号邮件时中断冲突的前台同步，单封和批量操作完成后从已提交进度恢复。
- [x] 断线恢复。空闲达到 5 秒的复用连接先用 NOOP 探测，最长等待 2 秒。复用中的只读请求遇到网络错误时在原时限内重新认证并最多再读一次。取消、超时或异常后不保留半截响应。后续同步沿用有上限的退避重试。
- [x] 跨设备删除和移动对账。对缺少 FLAGS 的缓存 UID 分批发起 UID SEARCH，要求明确的查询结果、命令成功、原文件夹 UIDVALIDITY 不变以及本地版本一致。只清理原文件夹中确认消失的记录。目标文件夹下次同步时按自己的 UID 读取移动后的邮件。
- [x] 缓存超过一万封的文件夹每轮核对最新 8,000 封，另轮换检查最多 2,000 封旧邮件。新增 folder_scan 表，扫描进度与邮件变更在同一个 SQLite 事务内提交。测试覆盖 12,001 封轮换、版本冲突回滚、跨账号同号邮件和重开数据库。
- [x] 工作区检查、仅协议特性检查和 86 项默认测试通过。模拟 IMAP 测试覆盖复用、失效重连、再次断开、请求取消、交互抢先执行、空结果和异常查询。另跑真实 Ultralight 的窗口集成测试通过。
- [x] Windows Release 在隔离目录成功打开第一阶段 v7 缓存并正常退出。新增 folder_scan 表，原未读索引保留，SQLite quick_check 返回 ok。2026-12-16 复核 Release 构建、工作区检查及 86 项默认测试通过。
- [ ] 未连接真实邮箱。仍待核验 QQ、Gmail 的并发连接限制、不同网络下的延迟和跨设备移动体验。服务端不支持按 UID 搜索或回复不明确时保留本地缓存。

### 2026-12-16 · 第三阶段附件、缓存和大邮箱

- [x] 首次阅读查询 IMAP BODYSTRUCTURE 和 RFC822.SIZE。常见 multipart/mixed、alternative 和 related 树按段读取正文和 MIME 头，按真实正文偏移匹配解析器附件 ID。分段映射与正文在同一事务保存，按账号隔离，UIDVALIDITY 重建时级联清理。无法安全映射时沿用 64 MiB 整封读取上限。
- [x] 单段编码数据上限 256 MiB。按 512 KiB 分块校验 UID、分段路径、偏移和长度，再解码到临时文件。完成后避免覆盖已有文件，失败时丢弃临时文件。所选附件均有映射时只下载转发所需分段，仍检查 16 MiB 限额。模拟 IMAP 验证 100 MiB 附件预览不取文件体，另实际传输 96 MiB Base64，192 块解码为 72 MiB 文件并逐块校验。覆盖错误 UID、偏移、编码、命令拒绝和邮箱版本变化。
- [x] 正文和内嵌缩略图按最近访问顺序回收，默认 256 MiB，进程环境变量 MARU_CACHE_MB 可配置。统计逻辑载荷，SQLite 空闲页可复用。Release 在独立 v7 数据库启动和退出正常，quick_check 通过。1 MiB 上限下五封 512 KiB 邮件保留最近两封正文，五份邮件头、草稿和发件箱均保留。
- [x] 单文件夹未筛选的前 1,000 条偏移内按日期和会话索引取最新邮件，满页停止。对照验证跨账号、时间相同、翻页和筛选。十万封、25,000 个会话、每页 80 条、21 轮。调试版默认会话首屏 P95 从 376.650 ms 降至 2.590 ms。Windows Release P95 为首屏 0.473 ms、末页 10.723 ms、关键词 4.296 ms、会话首屏 1.398 ms。
- [x] measure-reader.ps1 新增 -Rounds 参数。Windows Release 测试窗口使用实际 Ultralight、60 封缓存样本和 40 轮切换，约 439 秒内记录 21,767 个工作集样本。2,400 帧中位 155 ms，P95 为 291 ms。含辅助进程峰值 83,767,296 字节，清空阅读区后平均 29.99 MiB。后半段每 300 帧主进程工作集中位数为 35.55、35.30、35.52、35.58 MiB。测量期间有并发编译，耗时仅供参考。
- [x] 工作区检查、仅协议特性检查、格式检查、91 项默认测试、独立滚动和真实辅助进程集成测试通过。Clippy 仍有 6 条既有建议。未升级依赖。
- [ ] 真实 QQ、Gmail 的分段兼容性和弱网吞吐尚未验证。旧缓存缺少分段映射、特殊编码或超出预览预算时可能仍需整封读取。合成阅读压测未覆盖整日运行和真实网络。

### 既有优化与验证记录

- [x] 2026-12-14 增量同步只对已读或星标变化的邮件执行更新，保留文件夹版本冲突检查。SQLite 触发器验证重放同一批标记时没有再次更新邮件。会话索引在事务内复用 SQL 语句，2,000 封模拟邮件头的五轮调试构建测试中位耗时由 231.9 ms 降至 113.1 ms。
- [x] 缓存命中只刷新阅读工具及当前邮件的已读和删除状态，复用原邮件列表。正文文本在 UI 和后台之间共享。首次下载和旧缓存补全仍刷新列表及会话。
- [x] 合并连续 IMAP UID，按命令长度拆分稀疏集合。模拟服务器验证连续 10,000 个 UID 的标记请求从 40 条降到 1 条，所有标记均被解析。被拒时丢弃不完整结果，切回每批 250 个显式 UID。未更改初次同步取最近 100 封的策略。
- [x] Windows Release 通过 Slint 软件窗口连续绘制 60 封模拟邮件。无编译负载时采样 1,397 次，单封阅读耗时中位数 392 ms、P95 为 511 ms。两进程工作集合计峰值 107.09 MiB，清空阅读区后一秒平均 30.69 MiB。另一次并行编译时峰值 114.48 MiB。测试方法见[技术指南](docs/guide.md#连续阅读测试)。
- [x] 独立实验比较 15 个合成页面。复用渲染器并逐页新建会话和视图，位图与链接输出一致，独立进程与复用实验中位耗时分别为 396.3 ms 和 113.6 ms。释放视图并清理缓存后辅助进程仍保留约 67.9 MiB。当时保留逐页退出模式，后续限时复用结果见下。
- [x] 2026-12-15 连续阅读时限时复用 Ultralight 辅助进程。每次排版新建非持久会话、文档路径及视图，结束后移除文档并请求清理缓存。最多连续排版 16 次，空闲 3 秒释放，超过 2 MiB 的离线 HTML 或超过 3,145,728 像素的位图不保留进程。旧版单次排版程序仍可使用。与旧 Release 对比，15 个 800 × 1200 合成页面位图及链接区域逐字节一致。
- [x] 最小化和关闭到托盘触发阅读器挂起。取消排版并清空位图与链接区域，恢复时按当前邮件排版。真实辅助进程集成测试覆盖挂起和恢复回调、选中邮件及链接区域，未做系统托盘手动操作测试。
- [x] 长邮件分段绘制采用至少一个视口、约 768 Ki 像素的画布，滚动后检查重绘再读取位图。125% 缩放下 750 × 10000 色带图与旧版逐字节一致。相同 SDK 下单次排版进程的 Windows 峰值工作集三轮中位数由 64.87 MiB 降至 58.13 MiB。该轮主程序仍持有当前邮件的完整分段位图。
- [x] Windows Release 复测同一组 60 封模拟邮件，703 次采样共观察到 4 个辅助进程。切信中位耗时 148 ms、P95 为 223 ms，合计峰值 110.61 MiB。末帧完成约 2.99 秒后辅助进程退出，此时保留邮件的平均工作集 30.59 MiB，清空阅读区后一秒平均 30.65 MiB。峰值较原基线增加 3.52 MiB。
- [x] 2026-12-15 正文每 256 行为一段，按 32 像素块无损存储纯色区域。密集图像段保留原始数据。Slint 只读取可见区域和上下 64 物理像素边缘的段。独立软件绘制测试在 100% 和 125% 缩放下从 48 段色带顶部跳至末尾再返回，验证图带顺序、101 行末段和按需读取。单测覆盖混合像素、末段和截断输入。
- [x] 对旧长邮件测试样本在 125% 缩放下的 727 × 10345 位图按相同算法独立计算，逐字节还原一致。41 段像素及标志的估算存储量由 28.69 MiB 降到 7.89 MiB，不包含可见图片解码、容器开销及辅助进程。
- [x] Windows Release 用同一组 60 封合成邮件运行三轮。主程序工作集峰值 32.89 / 33.01 / 32.92 MiB，原基线 36.47 MiB。两进程合计峰值 108.36 / 108.49 / 109.04 MiB，原基线 110.61 MiB。清空阅读区后均值 29.35 / 29.02 / 28.67 MiB。切信中位耗时 153 / 152 / 154 ms，P95 为 233 / 254 / 230 ms，较上轮 148 / 223 ms 有所增加。三轮都只观察到 4 个辅助进程，最后一个空闲约 3 秒退出。
- [x] 2026-12-15 Windows 阅读器复用系统已选字体文件的只读映射，按原字体集合索引构建字形，最多缓存 8 个文件。映射不可用、字体已在内存中或文件超过 64 MiB 时沿用平台结果。与上一版比较，15 个图文及多字重样本和 125% 缩放下 726、727、728 像素宽的三组长邮件输出均逐字节一致。扩展 smoke.py 覆盖 10 种字体声明、多字重、斜体和重复使用。
- [x] Windows Release 同组 60 封离线合成邮件连续阅读三轮，合计工作集峰值 75.86 / 75.31 / 75.79 MiB，三轮峰值中位数由 108.49 降至 75.79 MiB。辅助进程峰值 44.05 / 43.95 / 43.97 MiB。清空阅读区后均值 29.79 / 29.28 / 29.36 MiB。切信中位耗时 155 / 151 / 152 ms，P95 为 221 / 227 / 218 ms。每轮观察到 4 个辅助进程，空闲约 3 秒退出。该组样本低于 100 MB。
- [ ] 仍需验证真实桌面长期阅读、密集图片和更多字体组合下的整体工作集。另测 125% 缩放、727 × 10345 长邮件时辅助进程单独峰值为 63.41 MiB，未统计该样本的主程序工作集。macOS 与 Linux 沿用原有字体加载方式。
- [x] 2026-12-14 搜索框连续编辑等待 150 ms 后提交最后的词，清空搜索与切换未读筛选立即执行。搜索、分页、分组和多选模式切换只刷新邮件列表，勾选只更新对应行和选择计数。按页保留一份含账号和文件夹的邮件数据。
- [x] 后台同步直接查询账号的收件箱 ID，保留旧缓存的自定义 ID 和大小写兼容。状态变化只改对应账号行，后台账号成功同步时按当前视图决定是否刷新邮件列表。使用 Python SQLite 3.53.4 内存库验证查询，保留未读索引，100 个文件夹、10 万封邮件、101 次对照，定位收件箱中位耗时从 746.5 µs 降至 15.4 µs。此测量不包含 IMAP 或界面绘制。
- [x] 编辑草稿时就地更新变化的字段，保留附件、转发来源和回复引用。发送前按已验证的附件大小预分配读取缓冲，保留文件变化检测。
- [x] 工作区检查通过，68 项默认测试通过、3 项默认忽略。另用 Ultralight 验证窗口回调，覆盖搜索编辑合并、清空、选中和取消时复用列表。存储与草稿测试覆盖翻页后的邮件归属及编辑时附件与引用信息的保留。
- [x] 2026-12-14 空闲维护按最近的同步、发件和草稿期限安排。没有更早任务时每 5 秒检查一次，编辑草稿时保留 550 ms 保存间隔。发件箱先按已有索引只读筛选到期账号，保留事务内复查、重试、SMTP 中断确认和已发送留底恢复。
- [x] 账号栏一次汇总各账号所有文件夹的未读数。Windows Release 模拟 8 个账号、160 个文件夹、16,000 封邮件，三轮各 101 次。空发件箱检查中位数从 391–461 µs 降至 30–35 µs，未读汇总从 569–654 µs 降至 216–251 µs。
- [x] 会话查询先按账号和会话排序分页，再读取当页邮件头和正文摘要。独立运行万封 SQLite 基准，2,500 个会话、每页 80 条、21 次查询，会话聚合中位数从 54.335 ms 降至 33.732 ms。
- [x] 阅读会话结束后忽略旧正文和图片结果，排队中的正文任务在解析前检查会话，远程图片在请求、重定向和解码前检查会话。已在执行的阻塞操作仍需等到返回或超时。
- [x] 在阅读区选择附件保存位置，校验文件名并保护同名文件。
- [x] 写信支持添加和移除附件、显示单项和总大小、恢复草稿附件路径并发送混合 MIME。
- [x] 加入可配置轮询、离线状态、指数退避及休眠恢复探测。
- [x] 加入写邮件、回复、聚焦搜索及手动同步快捷键。
- [x] 为页面、后台命令、浏览器临时 HTML 及附件内存设置上限。
- [x] 在 Windows 通过工作区测试，补充 Release 配置与 README。
- [x] 核对最终 Windows Release 的大小、运行库、GUI 子系统并完成 5 分钟离线挂机采样。
- [ ] 在 macOS、Linux 编译并实机核验对话框、凭据与清理行为。
- [ ] 进行高 DPI、冷启动首屏时延及更长期跨平台性能复测。

## 服务商预设与网易 IMAP 兼容

- [x] 内置静态邮箱预设，按邮箱域名自动识别，并提供腾讯企业邮、阿里企业邮和自定义选项。
- [x] 账号弹窗自动填写服务器、端口和加密方式，保护手动编辑，并按服务商显示授权提示。Outlook 个人邮箱显示 OAuth2 提示并禁用连接测试与保存。
- [x] 账号配置保存服务商、加密方式、IMAP ID 和 SMTP 留底标志。旧 SQLite 账号、缓存和系统凭据索引沿用原 ID，旧配置 JSON 在读入时兼容解析。
- [x] 网易 163、126、yeah.net 登录后、首个邮箱命令前发送 RFC 2971 ID。IMAP 和 SMTP 分别支持隐式 TLS 与必须升级成功的 STARTTLS。
- [x] 用户在真实 QQ 邮箱账号上确认登录和邮件同步成功。
- [x] 用户使用真实 QQ 邮箱账号给自己发信，并确认收到该邮件，实际收发通过。
- [ ] 复测其他服务商的真实账号登录，以及发信后的服务端已发送留底行为。

Windows 本地 TLS 回环验证了 IMAP 和 SMTP 的隐式 TLS 与 STARTTLS。回环 IMAP 服务要求客户端在 `LOGIN` 后、`NOOP` 前发送 `ID`，并核对了 Maru 名称与版本。端口和认证参数参照服务商文档。[网易邮箱](https://help.mail.126.com/faq.do?categoryID=90&m=list) · [Microsoft Outlook.com](https://support.microsoft.com/en-gb/outlook/pop-imap-and-smtp-settings-for-outlook-com) · [Apple iCloud](https://support.apple.com/102525) · [新浪邮箱](https://help.sina.com.cn/comquestiondetail/view/160/)

`cargo clippy --workspace -- -D warnings` 和 `cargo test --workspace` 均通过。24 项单测通过，真实账号集成测试默认忽略。Slint 软件渲染自检通过原生鼠标和键盘事件验证了 iCloud 自动填充、提交更新后的服务器字段，以及 Outlook 的 OAuth2 提示和连接按钮禁用。

## M5 · 托盘、新邮件通知和可靠投递

- [x] SQLite v3 保留已有邮件缓存和账号配置，迁移旧草稿到独立表。
- [x] 写信和回复自动保存草稿，支持手动丢弃，SMTP 接受后清理与发件任务绑定的草稿。
- [x] 发信先持久化到本地队列，支持网络失败退避和手动重试。SMTP 已接受后只重试 IMAP 留底，投递结果未知时要求人工确认。
- [x] 用同一个 Message-ID 检查 Sent 文件夹，按服务商留底策略和账号开关决定是否 APPEND。
- [x] 系统托盘提供打开、同步和退出。关闭时留在托盘可配置。增量未读来信使用系统通知，同批多封合并。
- [x] Windows 工作区检查、TLS 回环、托盘恢复与内存实测通过，临时 HTML 清理测试通过。
- [ ] 在 macOS 和具有 StatusNotifierItem 宿主的 Linux 桌面实机复测。

Windows 工作区通过 `cargo clippy --workspace -- -D warnings` 和 `cargo test --workspace`，26 项单测通过，真实账号集成测试按默认设置忽略。隔离 TLS 回环先关闭 SMTP，再恢复连接，随后人为拒绝一次 IMAP 留底并手动重试。最终 SMTP 投递一次、APPEND 成功一次，留底内容与队列保存的 MIME 一致。Windows WinRT 接受了合成邮件通知。

Windows Release 为 16,528,384 字节，PE 使用 Windows GUI 子系统。使用隔离配置和 3,000 封合成缓存邮件，验证默认关闭时退出、启用托盘模式后关闭时隐藏、通过托盘恢复，以及重复关闭和恢复 50 次。另连续驻留 5 分钟，21 次采样的工作集为 28.61–29.15 MiB，句柄数为 231–241。临时 HTML 的数量上限及清理由工作区测试覆盖。更长期的资源基线留给 M8。

## M6 · 多账号与搜索

### M6.1 · OAuth2 与多账号后台

- [x] 在系统浏览器启动 Microsoft 与 Google 的 Authorization Code + PKCE S256 授权。监听随机 IPv4 回环端口，检查 Host、state、重复参数、用户拒绝与超时，收到回调后关闭监听。
- [x] 按账号将访问令牌、刷新令牌和到期时间保存到系统凭据库。IMAP 与 SMTP 在认证前共用刷新流程，处理刷新令牌轮换、服务商仅返回新访问令牌以及需要重新授权的事件。
- [x] 保留密码和授权码登录。按锁定源码实现并验证 IMAP `AUTHENTICATE XOAUTH2` 与 SMTP `AUTH XOAUTH2`，托管令牌绑定账号、用户名与服务商协议主机。
- [x] 每个账号独立同步收件箱、退避与等待恢复。核心命令支持添加、切换、删除、立即同步、启动及取消授权。后台事件携带账号标识。
- [x] SQLite v4 迁移旧账号配置，账号范围覆盖列表、正文、附件、已读状态、草稿与发件任务。统一收件箱支持分页和字面关键词检索，同一收件时间按邮件行 ID 排序。
- [x] 使用模拟授权和令牌端点、回环 SASL、临时 SQLite 与 Windows 原生凭据库验证。

服务商配置接受 `OAuthConfig` 或环境变量 `MARU_MICROSOFT_CLIENT_ID`、`MARU_GOOGLE_CLIENT_ID`。使用桌面应用注册，回调地址为 `http://127.0.0.1:<随机端口>/`。Google 注册信息包含客户端密钥时，可通过 `MARU_GOOGLE_CLIENT_SECRET` 提供。Microsoft 请求 IMAP、SMTP 委托权限及 `offline_access`，Google 请求 IMAP/SMTP 所需的 `https://mail.google.com/`。[Microsoft 协议授权](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) · [Google 桌面应用授权](https://developers.google.com/identity/protocols/oauth2/native-app) · [Google 邮件协议授权](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol)

- [x] 登录和授权续期可读取 Maru 数据目录中的 `.env`。缺少配置时，账号弹窗显示对应的 Client ID 变量名。
- [x] 用户使用真实 Gmail 账号完成 Google OAuth2 浏览器授权，并确认邮件同步成功。

桌面后台继续负责当前文件夹与通知，其他已保存账号由核心调度器分别同步。用户已确认真实 QQ 账号自发自收。

Windows 工作区通过 `cargo check --workspace`、`cargo clippy -p mail-core -- -D warnings` 和 `cargo test --workspace`。默认测试通过 34 项，另有 2 项按设计忽略。长令牌凭据库测试已在 Windows 单独执行并通过，真实邮件投递集成测试按默认设置跳过。

### M6.2 · 多账号桌面交互

- [x] 左栏切换独立账号与全部收件箱，按账号显示缓存未读总数和同步状态。
- [x] 聚合列表支持分页、关键词及未读过滤。每封邮件显示来源账号，阅读和回复使用所属账号。
- [x] 账号设置支持添加多个邮箱、浏览器 OAuth2 授权和取消、现有账号重新授权、确认删除后的凭据与本地缓存清理。
- [x] 写信可选择发件账号，回复默认使用收件账号。跨账号发送保留发件账号原有草稿。
- [x] 桌面交互通过命令通道发送，后台通过 Slint 弱引用回写。

桌面复测可先添加两个账号，从左栏切换到「全部收件箱」，打开另一账号的邮件并回复。核对默认发件账号，再从下拉框换成另一个账号并检查它的发件箱。授权使用 M6.1 所列环境变量。打开 Outlook 或 Gmail 的浏览器授权后，可以在回调前点「取消授权」并重试。删除测试应使用专门的测试账号，核对它从聚合列表移除并检查剩余账号的缓存。

Windows 验收通过 `cargo clippy --workspace -- -D warnings` 和 `cargo test --workspace`。38 项默认测试通过，另有 2 项按默认设置跳过。Windows 原生凭据库测试已单独通过，真实邮件投递测试保留手动运行。窗口回调测试使用两个隔离的 SQLite 账号，通过真实命令通道验证切换、来源标识、回复默认账号、选择其他发件账号及写入正确的发件箱。本地 OAuth 测试验证取消时释放回环端口。测试源码见 [桌面窗口回调](crates/mail-app/src/integration_tests.rs)、[OAuth 回环](crates/mail-core/src/oauth/tests.rs)、[账号删除](crates/mail-core/src/scheduler/tests.rs) 和 [跨账号发件](crates/mail-core/src/storage/delivery.rs)。

### M6 后续界面与搜索

- [ ] 提供账号停用与恢复，以及按文件夹和收件时间筛选。
- [ ] 评估 SQLite FTS5 对已缓存正文、中英文搜索与索引大小的影响。
- [ ] 验证新旧账号、凭据及缓存升级，并检查多账号资源上限。

## M7 · 会话、邮件编辑与批量整理

- [x] SQLite v5 增加 Message-ID、In-Reply-To、References 和会话索引，保留已有账号、正文、附件与队列。按账号聚合，按分页打开跨文件夹历史。
- [x] 回复全部沿用 Reply-To，合并 To/Cc 并剔除收件账号地址。转发在发送时取所选原 MIME 附件，合入现有附件数量和大小上限。
- [x] 默认纯文本发送。选中 Markdown 排版时生成纯文本和安全 HTML 的 multipart/alternative，可与转发附件组合。
- [x] 原生阅读区展示受限 CID 缩略图和 HTTP(S) 链接。检查链接时展示完整域名和目标 URL。旧缓存能直接打开正文，并在可联网时补取新版详情。
- [x] 多选支持批量标记已读和未读、归档、删除。按账号及源文件夹发送 UID 集合，服务端确认后写入缓存。失败项留在选择列表。

Windows 已通过 `cargo clippy --workspace -- -D warnings`、`cargo test --workspace` 和格式检查。默认测试通过 44 项，原生凭据库及真实邮箱投递测试按默认设置跳过。M7 使用本地模拟 IMAP、MIME 样例和隔离 SQLite 测试，无真实邮件投递。

Windows 测试路径覆盖 [会话与 SQLite](crates/mail-core/src/storage/threads.rs)、[回复全部](crates/mail-core/src/mail_headers.rs)、[转发与 Markdown MIME](crates/mail-core/src/smtp_client.rs)、[内嵌图与链接](crates/mail-core/src/parser/media.rs)、[批量 IMAP](crates/mail-core/src/imap_client.rs) 和 [桌面窗口回调](crates/mail-app/src/integration_tests.rs)。可用隔离测试邮箱从「按会话」打开历史、在阅读区转发带附件的邮件，再选择两个邮件执行「已读」和「归档」。归档使用服务端提供的归档文件夹。

### 后续联调

- [ ] 接入服务商的授权撤销流程及账号设置入口。
- [ ] 使用注册的桌面应用验证 Outlook 与 Gmail 真实账号授权、收发及重新授权。
- [ ] 添加签名并复测各平台的原生编辑体验。

## M8 · 发布与长期运行

### M8.1 · Windows 11 窗口、邮件协议和万封基线

- [x] 使用 Slint 的原生窗口句柄和 Windows DWM 设置系统标题栏、应用深浅色及 Mica。DWM 拒绝背景材质时沿用 Fluent 纯色。
- [x] 支持冷启动与运行中转交 `mailto:`，按 RFC 6068 解码收件人、抄送、主题和正文，链接草稿独立于普通草稿。
- [x] 发布版嵌入多尺寸图标和版本资源，[技术指南](docs/guide.md)提供 ZIP 打包及当前用户协议注册说明。
- [x] 新增隔离的万封 SQLite 压测，覆盖真实首屏列表、关键词查询和会话聚合。
- [x] 核对缓存边界。SQLite 页缓存设为约 4 MiB，查询临时表可落盘。邮件列表与会话历史各保留一页 80 条，批处理上限 500 封，待处理邮件链接上限 8 个，原版与图片临时输出共保留 12 个。每次同步最多暂存 2,000 个增量邮件头及最多 10,000 个缓存 UID 的标志，原始 MIME 单封上限 64 MiB。

Windows 11 Build 26300，Intel Core i5‑1135G7。使用 Release 版测试程序向临时 SQLite 写入 10,000 封邮件、2,500 个会话，种子写入用时 74.894 ms。每次读取 80 条，样本为 21 轮。首轮指同一工作进程写入种子后的首次查询。

| 查询 | 首轮 | 中位数 | p95 |
| --- | ---: | ---: | ---: |
| 首屏列表 | 0.446 ms | 0.470 ms | 0.510 ms |
| 关键词搜索（SQLite LIKE） | 2.542 ms | 2.879 ms | 4.011 ms |
| 会话聚合 | 45.123 ms | 48.239 ms | 53.785 ms |

复跑命令与协议注册方式见 [技术指南](docs/guide.md)。测试路径为 [万封邮件基准](crates/mail-core/src/storage/benchmark.rs)、[链接解析](crates/mail-app/src/mailto.rs) 和 [单实例转发](crates/mail-app/src/instance.rs)。

最终 Windows Release 为 **18,888,192 字节（18.01 MiB）**。PE 子系统为 Windows GUI，含 Maru 图标组和文件版本 0.1.0。使用同规模的独立离线配置每秒采样，共 15 次，工作集 34.61–34.80 MiB，私有内存 13.25–13.46 MiB，句柄数为 253。该数据是短时驻留基线。

Windows 原生测试读回 DWM 的 Mica 类型及深色标题栏标志。分别由命令行冷启动和向已有进程转交 `mailto:`，核对了收件人、百分号解码、换行与草稿隔离，且次实例正常退出。协议注册步骤记录在[技术指南](docs/guide.md)，验收通过直接启动命令完成。

`cargo clippy --workspace -- -D warnings`、`cargo test --workspace` 与 `cargo build --release` 均通过。47 项默认测试通过，3 项按默认设置跳过，万封压测已单独通过。

### M8.2 · Fluent 界面评审验收（已完成）

- [x] 浏览器预览默认清洗 HTML。远程图片和邮件内联脚本可分别确认或一次确认全部启用，仅当前预览页有效。Chromium 已验证默认拦截、取消确认、隔离框架和重新加载后重置。

- [x] 固定账号弹窗的标题和操作底栏，仅滚动表单。连接测试通过后启用保存，删除账号独立分区并保留二次确认。
- [x] 整理左栏账号、写信和文件夹导航。收紧中栏搜索、筛选与虚拟邮件列表，为长文本及滚动条预留空间。
- [x] 阅读区将回复、转发、标记已读或未读、查看原版和删除按钮放在同一行。查看原版启动失败时在阅读区显示原因。已用合成邮件验证 Windows 默认关联失效时能改用 Chrome。主题最多两行，完整主题保留在可访问名称中。
- [x] 统一弹窗边框、输入框高度和选中态，调整写信操作顺序、账号状态点及发件箱空状态。
- [x] 使用 Slint 软件渲染器核对浅色与深色、100% 与 125% 缩放，覆盖最小窗口、高级设置滚动、长文本和阅读工具栏菜单。

- [x] 工作区检查、工作区测试和发布构建通过。用隔离数据目录验证 Windows Release 能打开主窗口并正常退出。

### M8.3 · 原生邮件富文本

- [x] 用 Slint 渲染 HTML 正文的标题、行内格式、引用、列表、分隔线、表格与内嵌图片。保留支持的字号、字体、颜色、背景、对齐和宽度。
- [x] 保留账单列对应关系和单列嵌套布局。外链沿用目标确认，远程图片显示占位，复杂 CSS 或超限文档降级并提示查看原版。
- [x] 为缓存中的内嵌图片追加可空 CID 字段，旧图片可继续在阅读区打开。使用回复、账单、含 CID 图片的电子报、营销邮件和复杂表格验证浅色、深色与窄窗口显示。
- [x] 品牌推送保留嵌套卡片、圆角行动按钮和封面比例。阅读区默认显示占位，用户可对当前邮件确认加载，已加载图片回到原位，链接仍走目标确认。使用两类合成推送分别截取加载前、确认和加载后状态。

### M8.4 · 复杂邮件的原生 CSS 排版

- [x] 2026-12-14 合并阅读区尺寸事件。后台接收前只占一个命令队列位置，同一缩放倍率下停拖 60 ms 后按最终尺寸排版。切换邮件、主题或 DPI 时立即处理，清除旧的排版计划。远程图片全部加载失败时保留正文，会话翻页只更新历史列表。
- [x] 用容量为 16 的队列验证 100 次连续尺寸变化只占一个位置。额外三轮 Ultralight 窗口测试记录到每轮从 1001 到 1100 物理像素的连续变化只向渲染器提交 1100 一次，未提交中间宽度。工作区检查及 66 项默认测试通过，另有 3 项默认忽略。
- [x] 2026-12-14 清理已无工作区调用方的旧原生正文模块和导出。提取链接与排版共用 HTML 树，查找内嵌图片时复用解析结果。仅在单次离线页面生成中复用相同图片的编码区间，直接输出 SVG 和视频的静态图片标签。Ultralight 辅助进程从管道直接读入页面缓冲区。
- [x] Windows Release 合成样本对照。250 个表格、同一张 512×256 图片引用 12 次，4 轮各 20 次，生成离线正文含校验平均从 105.0 ms 降至 11.1 ms，校验一致。另用 6 MiB 注释填充页面对照三次，辅助进程峰值工作集中位数从 88.1 MiB 降至 78.9 MiB，位图及链接输出一致。工作区检查通过，66 项测试通过、3 项默认忽略，另通过真实渲染器窗口测试和五档 DPI 冒烟测试。
- [ ] 后续在连续切换真实图文邮件时测量主程序与辅助进程合计工作集，单进程合成样本不能验证 100 MB 整体目标。
- [x] 移除内置 LiteHTML、配套 C++ 源码、Cargo 依赖和旧版绘制路径。HTML 与转义后的纯文本统一交给 Ultralight，Slint 只显示位图和链接区域。
- [x] 保留常见邮件模板的嵌套表格、单元格间距、媒体查询、渐变和水平溢出滚动。图片仍按当前邮件授权，链接沿用目标确认。
- [x] 正文保留 `time`、`data`、`address`、`mark`、`ins`、`del`、`kbd` 和其他常见文本标签的 CSS 样式，并支持 `wbr` 换行点与默认隐藏的预览文字。宽窄截图中，参考编号保持成一行或在指定位置拆行，抽样文字纵向偏差不超过 1 像素。
- [x] 正文下划线、上划线和删除线保留独立颜色、线宽，以及实线、点线、虚线、双线和波浪线。单测覆盖百分比线宽和透明装饰。合成通知在宽窄两档中，双删除线的两条线与浏览器落在相同像素行，虚线上划线相差 1 像素。
- [x] CSS 字距贯通原生测宽、换行和绘制，覆盖正负字距、继承及 `normal`。混用字号时计入各自的行高。合成账单在宽窄两档均与浏览器在同一处换行，抽样标题和编号的测宽差小于 0.02 像素，编号后的正文起点相差不超过 1 像素。
- [ ] 核对文字装饰的字形避让与线段节奏。
- [x] 使用脱敏的 Reddit、Twitch 推送和合成账单截取宽、窄阅读区。浏览器对照禁用脚本与联网。
- [x] 用含 CID 图片的合成 EML 验证 MIME 解码、缩放和圆角。图片在两种阅读区宽度下的坐标及尺寸与浏览器一致。
- [x] 修正 Twitch 顶部图片占位造成的纵向偏移。两档宽度的 70 × 70 像素封面占位与浏览器相差约 2 像素。自动高度容器里的百分比表格高度已通过回归测试，页脚背景边界与浏览器截图基本齐平。
- [x] 修正窄栏样式显示的表格间隔行。Reddit 样例中恢复三处 11 像素间隔，正文总高度差从约 44 像素降至约 11 像素。
- [x] 修复单元格内嵌套表格的垂直居中，以及嵌套表格对字号的继承。截图确认 Reddit 页眉右侧小图标恢复居中，缩略图不再显示原样式隐藏的红色替代文字。
- [x] 修正浮动图片受阻时的占位宽度和替代文字对齐，并让指定等宽的表格列共享剩余空间。Twitch 页脚两张图在宽窄阅读区的占位尺寸与浏览器一致，横向位置相差不到 1 像素，纵向相差约 2 像素。
- [x] 核对 Reddit 页眉约 6 像素的偏差。浏览器与 Maru 统一使用 Times New Roman 后，宽窄两档的页眉图标都从第 34 像素开始。窄档文档总高度仍相差约 5 像素。
- [x] 保留 CSS 的分数字号、磅值换算及文字绘制坐标。合成表格中明确的分数行高与浏览器对照，九处文字起点的纵向偏差不超过 0.25 像素。Reddit 窄栏多个标题的文字宽度与浏览器对齐，整封邮件的高度差仍存在。
- [x] 显式行高下，把内联图片的对齐范围与各字号的行距分别计入行框。回归覆盖 `vertical-align:middle`、`text-top` 和同一行混用 24px 与 10px 字号。
- [x] 缺少完整尺寸且没有替代文字属性的受阻内联图标使用 16 × 16 像素占位，保留 CSS 最大尺寸和作者明确指定的宽高。Reddit 首张互动卡片的三个图标与浏览器尺寸一致，横坐标偏差小于 0.1 像素。显式空替代文字保留占位和远程图片授权入口。
- [x] 修正 `vertical-align: text-top` 内联链接的基线和行框高度。独立样本覆盖含图标和纯文字链接；Reddit 窄栏整页高度差由 10.03 像素缩小到 5.28 像素。
- [x] 统一正文渲染后的验证。工作区检查通过，70 项默认测试通过，另有 3 项忽略。已验证辅助进程不可用时的文本提示、启用 Ultralight 时的 HTML 与纯文本窗口测试、5 档 DPI、本地网络拦截、长邮件分段输出以及最后一行的取整边界。正文位图上限为 12,582,912 物理像素，当时 Slint 每段读取 1024 行。Windows x64 发布版在 125% 缩放下已从长邮件开头滚动到第 60 段并回看中段。稳定工作集约 68.3 MB，切换至 Reddit 后约 38.4 MB，切换期间两进程工作集之和采样峰值约 169.3 MB，仍高于 100 MB。记录位于 target/native-layout-study/ultra-only/measure.csv。
- [ ] Windows 上已验证 MSVC 和 CMake 两种构建方式，macOS 与 Linux 仍需用对应 SDK 在实机核验。
- [x] Windows x64 发布版接入 Ultralight 2.0.0-beta.3。每次排版用独立进程，清洗后的 HTML 和获准图片通过管道传入，渲染完成即退出。脚本禁用，CSP 仅允许内嵌图片。超限、超时或缺少辅助程序时仅提示并显示邮件文本。工作区检查和 104 项测试通过，另有 4 项默认忽略。已通过启用辅助进程的窗口测试和本地离线测试。
- [x] 修复 Ultralight 在 Windows 高 DPI 下的正文模糊。Slint 传入物理像素和窗口缩放倍率，辅助进程按倍率排版，正文和链接使用逻辑坐标。验证 100%、125%、150%、175%、200% 及固定逻辑宽度下的倍率变化。175% 时媒体查询临界值可能有 1 CSS 像素取整差异。工作区检查及 104 项默认测试、辅助进程和窗口集成测试通过。125% 发布版隔离样本稳定工作集为 Reddit 45.17 MB、Twitch 42.52 MB，合计采样峰值 149.94 MB。后续长邮件改用分段输出。记录位于 target/native-layout-study/ultra-integrated/measure.csv。
- [ ] 继续降低短时峰值，评估位图正文文字选择。高 DPI 修复前，2026-12-14 隔离邮箱实测，Reddit、Twitch、60 段带图长邮件稳定工作集分别为 44.04、42.45、62.66 MB。约 20 毫秒间隔采样，主程序和辅助进程合计峰值 143.42 MB，超过 100 MB。记录位于 target/native-layout-study/ultra-integrated/measure-before-dpi.csv。
- [x] 独立验证 Ultralight 2.0.0-beta.3（Windows x64）。5 个脱敏或合成样本按两种宽度切换 100 次，禁用脚本、阻止远程图片。默认和低内存模式平均专用提交量分别为 122.7 和 112.5 MB，系统 WebView2 对照组（不含宿主）为 233.8 MB。低内存模式工作集峰值 118.5 MB，主动清理后 43.2 MB。独立测试时超出整机客户端预算。截图和采样在本地 target/native-layout-study/ultra-test。
- [x] 修正 Windows 下 Noto Sans SC 默认行高。16px 字体默认行高为 24px，显式设置 16px 时保持 16px。Reddit 对照样本窄版和宽版整页高度与浏览器分别相差 0.48px 和 0.25px，仍需独立评估图片与卡片的视觉还原。
- [x] 扩大受阻图片占位和替代文本的样式覆盖。行内替代文字支持按宽度换行、不同字号和空文本，块级图片保留尺寸和对齐，空占位仍保留图片授权记录。加载图片后恢复实际图片布局。宽窄截图覆盖 18 种情况。
- [x] 修正内联块图片的替代文字基线。受阻图片样本的后续文字不再因图片高度发生累计偏移，宽窄截图已重新核对。
- [ ] 继续核对较大行高的替代文字基线，以及占位图标的像素差异。
- [x] 核对替代文字的空白字符测宽和截图。普通文本合并连续空格，`white-space: pre` 保留空格，空白文字保留缺图标记。浏览器与原生截图覆盖普通、预格式和窄栏情况。
- [x] 中文、日文和韩文替代文字可在常见字符边界换行。中文快递通知在 80 像素窄框内换成三行，截图与浏览器对照，测试验证文字完整和图片框高度。
- [x] 常见中文左括号、书名号及引号与后续文字保持在同一行。含括号的 80 像素窄栏样本从四行修正为与浏览器一致的三行。
- [x] 扩展汉字的四字节 UTF-8 编码按字符边界换行，测试验证全文完整且不拆分字节。
- [x] Windows 存在 SimSun-ExtB 时，纯扩展 B 区汉字文本采用该字体测宽与绘制。受阻图片样本中此前缺失的字形已显示，换行与浏览器一致。
- [x] Windows 上普通汉字、拉丁字母与扩展 B 区汉字混排时，分段使用对应字体测宽和绘制。正文和受阻图片替代文字的混排样本已与浏览器截图对照。
- [x] 扩展汉字后面的 Unicode 变体选择符与前一个字保持同一字体片段，回归测试覆盖补充平面变体选择符。
- [x] Windows 软件渲染器以“前𠀀󠄀后”样本核对变体选择符的混排宽度与截图。带有和没有选择符的两组文字紧邻显示，整行宽度与浏览器相差小于 0.01 像素。
- [ ] 核对字体实际提供不同变体字形时的选择效果，以及其他平台上的字体回退。
- [ ] 继续核对东亚其他标点禁则、其他扩展汉字和 macOS/Linux 的字体回退。
- [x] 已加载图片按 CSS 的 `object-fit` 与 `object-position` 保持比例和裁切方向。合成 EML 在宽、窄两档复测方形裁切、宽幅等比和原尺寸显示，图片框横坐标与尺寸一致，纵向偏差不超过 1.5 像素。
- [x] SQLite v7 为内嵌图片保留原始尺寸，使用旧缓存缩略图时仍能离线阅读。缓存和远程下载的位图仍按原有上限解码，旧记录升级已通过测试。
- [x] 在 Slint 中绘制邮件的 CSS 背景图。合成 EML 在宽窄两档验证覆盖裁切、横向平铺、靠右等比和圆角裁切。远程背景图保留底色，随当前邮件的图片授权加载。
- [x] 表格、单元格和正文的旧式 `background` 属性支持内嵌及受限远程图片。用 8 × 8 像素纹理验证宽窄两档的密集平铺。原像素尺寸的图块交由一个 Slint 图元绘制，且作者 CSS 能覆盖旧式属性。
- [x] 缩放后的密集纹理支持原有平铺方向和起点。图块按尺寸重采样并在同一排版结果内复用。8 × 8 像素样例在宽栏缩放到 5 × 7 像素，在窄栏缩放到 7 × 5 像素，均与浏览器截图基本一致。
- [x] 响应式图片保留 `picture` 的媒体查询、`srcset` 的尺寸或密度候选，以及常用的 `sizes` 长度规则。宽窄截图分别显示不同的内嵌图片，图片尺寸一致，纵坐标偏差约 0.1 像素。远程候选按当前阅读区实际显示的图片进入授权列表。
- [x] 阅读区随 Maru 主题应用邮件的 `prefers-color-scheme` 规则。使用宽窄两档的浅色、深色截图核对渐变、底色和按钮，并验证主题变化会重新排版当前邮件及切换匹配的图片候选。
- [x] 含视频或嵌入 SVG 的邮件保留整封邮件的 CSS 布局。视频显示静态封面，远程封面沿用当前邮件的图片授权。用含 CID 视频封面的合成 EML 验证宽、窄栏排版。
- [x] 统一宽度和颜色的实线边框按四个角分别绘制，内嵌图片和视频封面沿边框内缘裁切。视频封面在宽、窄两档截图中的外角和上边缘抽样像素与浏览器一致。回归测试覆盖四角半径不同的样式。
- [x] 内嵌 SVG 的常见路径、基本图形、渐变和简单裁切可用原有锁定版本的 resvg 绘制。资源解析关闭，并限制元素、深度、输出像素和合成层大小。宽窄对照中的 SVG 图标都是 84 × 30 像素，横向位置一致，纵向相差 1 像素。
- [x] 内嵌 SVG 支持用 `<use>` 复用同一图中的路径、分组和 `<symbol>`，兼容 `href` 与 `xlink:href`。转换前限制展开节点数、属性大小和层级。测试覆盖外部引用、循环引用和高倍展开。
- [x] 实色和渐变卡片按横、纵两轴绘制椭圆角，实线边框保留每边宽度和颜色。相交圆角按 CSS 的共同系数缩放。合成邮件宽窄栏截图中，两处实线外边界的抽样坐标与浏览器相差不超过 1 像素。
- [x] 内嵌封面、单张背景图和重复背景沿椭圆角裁切，保留图片裁切位置与纹理起点。宽窄两档的轮廓抽样与浏览器相差不超过 2 像素，重复纹理在中央区域的最佳对齐无需平移。每次排版合成图的像素缓冲上限为 1.5 MiB，超出预算沿用基础圆角绘制。
- [x] 账单和通知邮件的直边虚线、点线和双线按各自线型绘制，等宽双线可沿椭圆角连续绘制。窄栏样本的短划和圆点数量与浏览器一致，宽栏样本的细点线相差 1 个点。
- [x] 四边同色、等宽、同线型的虚线和点线沿完整圆角轮廓绘制。宽窄栏样本中，虚线和粗点线的抽样外缘与浏览器相差不超过 1 像素，部分短划和圆点的起点仍有偏移。
- [ ] 继续核对不同边框颜色在角上的过渡，以及含文字、滤镜的 SVG。
- [x] CSS 改变内嵌 SVG 的显示尺寸时，后台按本次视口和 `viewBox`、`preserveAspectRatio` 重新绘制。测试覆盖居中、靠边、等比裁切与铺满。宽栏四个圆形的抽样边界与浏览器一致，窄栏相差不超过 1 像素。
- [x] 在 Windows 发布版复测长邮件滚动和峰值内存。滚到第 60 段及回滚至末段图片后，离屏正文与图片正常显示。另有 Slint 回归测试从首屏滚到后段图片并检查实际像素。
- [x] 在包含 SVG 渲染的 Windows 发布版复测混合长邮件与脱敏 Reddit、Twitch 推送。混合邮件含 60 个区块、6 张 CID 位图和 12 张 SVG，界面验证可滚到第 60 段，回滚后第 56 段的 SVG、第 51 段的 SVG 与位图均正常显示。
- [ ] 在 macOS、Linux 核对实际字体和窄栏布局。

当前内存验收目标为发布版的常驻工作集低于 100 MB，涵盖启动、空闲和阅读复杂邮件。已有的 Windows 隔离账号压测使用含 60 个区块和 6 张内嵌图的合成邮件。优化前工作集峰值为 52,412,416 字节。阅读区只在视口及其边缘创建正文控件后，同一邮件的工作集峰值为 49,373,184 字节。

包含 SVG 的 Windows 发布版在隔离收件箱中采样 520 次，历时 83.4 秒。打开邮件前的工作集峰值为 37,732,352 字节，纯位图基准为 49,512,448 字节，混合长邮件阶段为 54,611,968 字节，切换到 Reddit、Twitch 后整轮峰值为 54,759,424 字节。

文字装饰更新后，在 Windows 发布版的隔离收件箱复测相同的四封样本。共采样 550 次，历时 89.1 秒，混合长邮件滚到第 60 段并回滚验证第 51 段的 SVG 与内嵌位图。混合长邮件阶段的 Windows 工作集峰值为 52,105,216 字节，整轮峰值为 53,129,216 字节，低于 100 MB 验收上限。

Windows 工作区 104 项默认测试通过，此前另行运行 60 个既有邮件截图视图。此前的 Windows Release 使用空白隔离配置启动，12 次采样的工作集峰值为 31.73 MiB，私有内存峰值为 10.57 MiB。

### Maru 应用图标

- [x] 用 M PLUS 1p、Noto Serif JP 和 Zen Kaku Gothic New 的 Black 字重制作三款白底红点「丸」图标，字形高度压缩 8%，导出 SVG 和 1024 × 1024 PNG。见 [图标方案](design/logo)。
- [x] 补充 Zen Kaku Gothic New 短楔形红点对比稿，已检查 32 × 32 像素预览。
- [x] 补充 Noto Serif JP 笔锋版和 M PLUS 1p 信封折角版，均导出 SVG 和 1024 × 1024 PNG，已检查 32 × 32 像素预览。
- [x] 补充 Noto Serif JP 笔锋版的浅灰圆角细框对比稿，已检查 32 × 32 像素预览。
- [x] 补充 Noto Serif JP 笔锋版与直角框整体逆时针旋转 30° 和 45° 的对比稿，导出 SVG 和 1024 × 1024 PNG。
- [x] 补充 45° 菱形框搭配正立字形的对比稿，按视觉重心和手动预览确认字形偏移为 X=10、Y=-33，导出 SVG 和 1024 × 1024 PNG。
- [x] 补充上浅下深的双色菱形框对比稿，沿用确认的字形坐标，已检查 32 × 32 像素预览。
- [x] 补充亮朱红至深绯红的红点渐变对比稿，保留单色菱形框和确认的字形坐标，已检查 32 × 32 像素预览。
- [x] 补充菱形徽章稿，保留强化红色渐变，使用加粗的深灰渐变框与框外透明，已验证 1024 和 32 像素的透明角和白色内底。
- [x] 补充浅暖灰内底的菱形徽章对比稿，已检查 1024 和 32 像素的内底颜色和透明角。
- [x] 补充近黑底（#111111）和微亮黑底（#191919）的白字白框菱形徽章对比稿，保留红点渐变和透明角，已检查 1024 和 32 像素。
- [x] 补充微亮黑底的细白框与提亮红尾对比稿，已检查 32 × 32 像素预览。
- [x] 补充底板内凹、白框和字形凸起的浮雕对比稿，保留透明四角，已检查 32 × 32 像素预览。
- [x] 导出细白框版的 [Photoshop 分层稿](design/logo/maru-badge-layered.psd)，验证红点、白字、白框和深灰底板四个图层可独立读取。
- [x] 在 Affinity 中完成底板内阴影、字形短投影和框上渐变，保存四层可编辑的 [Affinity 稿](design/logo/maru-badge-affinity-effects.af) 和 1024 × 1024 透明 PNG。
- [x] 补充轻拟物 [Affinity 版本](design/logo/maru-badge-affinity-satin.af)，加强内凹与斜面明暗，底板颗粒保留为实时滤镜，验证透明 PNG 与 32 像素预览。
- [x] 补充 [加深立体层次的 Affinity 稿](design/logo/maru-badge-affinity-depth.af)，增强底板内阴影、白框斜面和字形投影，并补充 [进一步加深的版本](design/logo/maru-badge-affinity-depth-plus.af)。两版均保留可编辑图层并验证透明 PNG。进一步加深版统一外框内投影和字形投影方向。
- [x] 补充 [颜色层次版](design/logo/maru-badge-affinity-color-depth.af)，移除内外阴影和斜面，通过可编辑渐变和底板细颗粒呈现质感，已验证 1024 和 32 像素导出。
- [x] 补充 [正上方光源版](design/logo/maru-badge-affinity-overhead.af)，白字和红点使用零偏移柔影，并补充 [加深版](design/logo/maru-badge-affinity-overhead-deep.af) 和 [强柔影版](design/logo/maru-badge-affinity-overhead-strong.af)。强柔影版统一白框与白字的投影参数，将投影裁切在菱形轮廓内，并将红点投影置于白字下方。扩大柔影半径，并略降不透明度，保留零偏移和原有强度。已验证可编辑参数和透明 PNG。
- [x] 补充 [白字浅柔影试稿](design/logo/maru-badge-affinity-clean-center.af)，仅收窄白字投影，后采用强柔影构图，白字和红点同步使用 54 像素半径、79% 不透明度、57% 强度的零偏移柔影，红点投影仍在白字下方。白框不透明度加至 98%，强度加至 74%。
- [x] 确认 [Maru 主图](design/logo/maru-badge-affinity-overhead-strong.png)，另制 [16 像素图标](design/logo/maru-icon-16.png)，字形放大 10%，采用银灰框与纯色内底。打包 [多尺寸 Windows 图标](design/logo/maru.ico)，补齐 100% 至 400% 缩放每 25% 一档对应的任务栏尺寸，使用 Windows 解码器验证 16 至 256 像素的 20 帧。
- [x] 将定稿接入 Slint 主窗口、系统托盘和 Windows 发布资源。Windows 任务栏按请求的 DPI 选择匹配帧，中间档优先选更大的图标供系统缩小。实测当前 125% 返回 30 像素任务栏图标，并验证 100% 至 400% 每档的原生窗口查询及 16 像素标题栏图标。发布 EXE 的 20 帧图标与 ICO 逐字节一致。工作区 57 项测试通过，3 项按默认设置跳过，Release 构建通过。
- [x] 左侧导航栏的 Maru 标识使用同一定稿的 32 像素图标。

### 发布与长期运行后续验收

- [ ] 打包并验证 Windows、macOS 和 Linux 发布产物。
- [ ] 核对系统托盘、通知身份、原生文件对话框和卸载后的本地数据策略。
- [ ] 记录冷启动、高 DPI、待机恢复和长期后台资源基线。
- [ ] 建立版本升级、迁移回退和发布验证流程。

## 遗留记录

M4 在 Windows 通过 `cargo test --workspace`（18 项单测，真实账号测试默认忽略）和 `cargo build --release`。Release 为 16,078,336 字节，PE 为 Windows GUI 子系统，仅依赖 Windows 系统 DLL。回环 TLS 自检核对了收发的附件字节、回复头、添加与移除、四组 Slint 快捷键和断线后自动恢复。该自检注入了文件选择路径，唤醒调度使用模拟时钟。实际系统对话框交互和跨平台实机验证保留复测。编译、运行和轮询变量见 [技术指南](docs/guide.md)。

最终 Windows Release 使用约 3,000 封合成缓存邮件离线挂机 5 分钟，共采样 13 次。工作集为 27.18–27.70 MiB，低于当时的 50 MB 目标。更长期挂机及真实邮箱负载列入复测。

M3 在 Windows 通过 `cargo check --workspace`、`cargo clippy --workspace` 和 `cargo test --workspace`（15 项单测）。使用独立的 TLS 测试证书和回环 IMAP/SMTP 验证连接测试、账号保存、收信、读信、消毒导出与清理、搜索、回复、另写新信、已读标记和移至废纸篓。重启后离线打开了缓存正文和附件列表，并恢复了草稿。邮件只提交给本地测试 SMTP。第三方真实服务商的参数与授权仍可通过桌面设置或 M1 手动测试验证。

M2 在 Windows 11 使用 5 份本地 EML 样例、模拟 IMAP 和持久 SQLite 缓存验证核心流程。正文搜索覆盖已下载的邮件，标题与发件人搜索覆盖全部缓存摘要。真实服务商验证继续使用 M1 的手动测试。桌面界面接入由 M3 跟踪。

M1 在 Windows 11 通过 `cargo clippy -p mail-core -- -D warnings`、`cargo test -p mail-core`（9 项单测）和 `cargo test --workspace --locked`（10 项单测）。真实收发测试默认忽略，等待配置测试账号后手动执行。应用密码和调用方提供的 XOAUTH2 令牌均可用于相应认证方式，令牌获取和续期由调用方负责。

2026-11-27，Windows 11 x64，Rust 1.100.0 MSVC。通过 `cargo check --workspace`、`cargo test --workspace`（2 项单测）及单独启用 `mail-services` 的编译检查。后者对尚待接入的依赖给出未使用提示。Release 可执行文件的 PE 子系统为 Windows GUI。

发布版实测从五封邮件中按“图书馆”筛到一封，单击后显示对应正文；切到空草稿箱后列表和旧预览均清空。关闭窗口后进程退出。搜索和阅读后保持前台静置，间隔一秒采样三次，Windows 工作集均为 44,670,976 字节（44.7 MB）。

跨平台运行与完整客户端的内存验收在 M4 跟踪。
