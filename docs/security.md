# Maru 安全架构与发布检查指南

[返回首页](../README.md) · [构建与配置](guide.md) · [开发计划](../PLAN.md)

本文档汇总 Maru 邮箱客户端在 Goal S1–S8.1 阶段建立的纵深防御体系、数据库密钥与备份恢复机制、基于离线公共后缀列表的发件人认证判定规则、统一资源消耗预算、第三方组件清单与发布前安全检查流程。

## 1. S1–S8.1 安全架构总览

| 阶段 | 安全域 | 核心控制措施 |
| --- | --- | --- |
| **S1** | 账号凭据与服务器绑定 | 系统凭据库（`keyring`）按账号双分区存储凭据与服务器信任绑定（ID、邮箱、用户名、主机、端口、TLS 模式、认证方式、OAuth2 服务商）；`Secret` 析构 `zeroize` 清零；OAuth2 PKCE S256 + `state` + 锁保护原子切换。 |
| **S2** | 浏览器原版预览与远程资源隔离 | 临时 IPv4 回环监听（随机端口、256 位令牌、CSP nonce、最长 5 分钟、磁盘零临时文件）；`SessionPictures` 仅允许 HTTPS 443 公网域名/IP，禁止重定向与代理；脚本限定在无网 `srcdoc` + 限时 Blob Worker 内输出受限纯文本；外链在父页单列确认后打开。 |
| **S3** | Ultralight 操作系统级沙箱 | Windows 使用零能力 AppContainer（`Maru.Ultralight.Renderer.v1`）、Job Object（`KILL_ON_JOB_CLOSE`、`ActiveProcessLimit = 1`、384 MiB 内存上限、UI 限制）、显式句柄白名单、禁止子进程与动态代码缓解策略及最小环境块；拒绝目录联接/重解析点；失败严格 fail-closed 回退纯文本。 |
| **S4** | 附件安全与来源标记 | `AttachmentAssessment` 识别高危扩展名、双扩展名、空白/点号填充、MIME 冲突；`safe_filename` / `display_filename` 剥离 BiDi/RLO 与路径穿越字符；Windows NTFS 下在原子重命名前写入 `Zone.Identifier`（`ZoneId=3`）并调用 `IAttachmentExecute::Save()`（严禁 `Execute()`）。 |
| **S5** | 反钓鱼与发件人/链接保护 | 主题与显示名 BiDi 控制符净化、显示名冒充邮箱与 `Reply-To` 不一致告警、RFC 3492 Punycode 解码与同形域名检测、基于 `TrustBoundary` 的防伪造 `Authentication-Results` 截断解析、悬停/弹窗链接对比与账号隔离 `known_contacts` 陌生发件人联动。 |
| **S6** | 本地缓存加密与权限生命周期 | SQLite 应用层 AES-256-GCM 透明加密（Windows CNG / Linux OpenSSL / macOS CommonCrypto），独立随机 96 位 Nonce + 表/列/行级 AAD，HMAC-SHA256 盲索引，256 位随机主密钥按库路径隔离托管于系统凭据库；目录/文件收紧至当前用户与 `SYSTEM`（Unix `0700`/`0600`），启用 `secure_delete` 与内存临时表，支持保留天数与一键安全清缓存。 |
| **S7** | 资源消耗预算与供应链完整性 | 集中化 8 维邮件处理资源预算（MIME/DOM/CSS/图片像素/SVG/流式大小）与安全纯文本降级提示；`deny.toml` + `cargo-audit` + `cargo-deny` + CI 安全工作流 + 一键发布检查脚本；Ultralight SDK 2.0.0-beta.3 清单与启动前 fail-closed SHA-256 校验。 |
| **S8** | 数据可恢复性、认证加固与发布完整性 | 数据库身份与路径解耦（随机 `database_id` / `key_id` + `db-v2:` 凭据命名空间）、S6 v8 原地无重加密升级并保留旧备份密钥、游标+字节预算迁移防 OOM、保守的发件人域名对齐与冲突判定、Release 编译期固化 `maru-render.exe` SHA-256。 |
| **S8.1** | 离线 PSL 与域名认证准确性加固 | 接入完整离线 Mozilla Public Suffix List（`psl = "=2.1.280"`，覆盖 ICANN/PRIVATE/通配符/例外规则与 IDN），消除未知后缀末尾两段回退误判；按 `authserv_id` 分组禁止跨来源拼接 `Verified`，检测单段冲突字段，未知/自定义 ICANN 服务器仅精确匹配主机名。 |

### 1.1 本地数据库加密 v2、备份恢复条件与密钥生命周期

- **独立身份标识（`v9` / 加密格式 `v2`）**：每个新建或迁移后的 SQLite 缓存通过 `getrandom` 生成不可预测的 `database_id`（`db2-<32hex>`）和独立 `key_id`（`k2-<32hex>`），并在系统凭据库使用 `db-v2:<key_id>` 命名空间保存 256 位随机主密钥（与旧版 `db-v1:<scope_id>` 完全隔离）。`storage_meta.key_check` 通过 `v2|storage_meta|key_check|<database_id>|<key_id>` AAD 强绑定两者关联，绝不在数据库文件中存放明文密钥，也不根据不可信磁盘元数据删除或覆盖系统凭据库中的既有密钥。
- **备份恢复条件与限制**：在**同一台设备、同一操作系统用户、且系统凭据库中保留对应密钥**的前提下，支持原路径恢复、同路径重建新库后恢复旧备份、迁移或重命名数据库目录、以及多数据库共存。S6（`v8`）旧版加密库在验证 `db-v1:<scope_id>` 成功解密后原地升级至 `v9`，复用原 256 位密钥并保留旧 `db-v1:` 条目以保障升级前 S6 备份仍可恢复。**跨设备、重装系统或手动清除系统凭据库后的备份无法解密**（当前未实现导出恢复口令）。
- **密钥与数据生命周期**：`clear_local_cache`（一键清除缓存）仅清除可重新同步的邮件正文/索引/图片与文件夹缓存，完整保留账号配置、草稿、待发送队列及数据库密钥；`remove_account` 仅级联清理目标账号数据，不影响同库其他账号；凭据库暂不可用（`KeyStoreUnavailable`）、密钥缺失（`MissingKey`）、校验失败（`KeyMismatch`）或损坏（`DatabaseCorrupted` / `CorruptedMetadata`）时一律停止打开并保留原文件，严禁静默清空或重建。

### 1.2 发件人认证评估与状态含义

- **离线分析与能力边界**：Maru 不向外部发起实时 DNS、SPF/DMARC 记录、DKIM 公钥查询或第三方信誉检测，所有认证评估完全在本地离线执行，依据邮件进入账号可信接收边界后由可信服务商写入的 `Authentication-Results`（RFC 8601）与内置静态公共后缀列表进行综合判断。
- **公共后缀识别方式**：`crates/mail-core/src/security/domain.rs` 集成编译期静态嵌入官方 Mozilla Public Suffix List 数据的 `psl = "=2.1.280"`（`default-features = false`，覆盖 ICANN 与 PRIVATE 区域、多级后缀、通配符 `*`、例外 `!` 规则及 Punycode/Unicode 等价域），拒绝裸公共后缀、IP 字面量、`localhost`、非法标签及未知后缀作为组织域对齐依据（不再使用末尾两段截取回退猜想），并在发送、Reply-To 核验、链接比对和邮件认证中统一隔离共享托管平台（如 `github.io`、`pages.dev`、`s3.amazonaws.com`）的独立租户。
- **可信 `Authentication-Results` 来源与保守判定原则**：
  - 仅在账号 `TrustBoundary` 内部、且截断外部 `Received` 跳点前明确存在可信接收边界跳点（`by` 命中 `TrustBoundary`）时，才采纳对应跳点之上的 `Authentication-Results`；自定义/未知 ICANN IMAP 服务器仅精确匹配配置主机名本身（不再放宽到同组织域其他子域），未知后缀、PRIVATE 平台、IP 或 `localhost` 保持空边界。
  - 边界内多个 `Authentication-Results` 按 `authserv_id` 独立分组评估，禁止跨不同认证服务器拼接生成 `Verified`；缺失 `From` 域名、缺失对齐域名、单段字段重复/冲突（如重复 `header.from` 或 DKIM `header.d` 与 `header.i` 不一致）、DMARC `permerror`/`temperror`、结果冲突或来源不明一律降级为 `Unverified` 或 `Warning`（绝不展示绿色徽章）。
- **界面状态含义**：
  - **域名认证通过（...）**（绿色）：同一可信认证源确认 DMARC/DKIM/SPF 与 `From` 组织域对齐通过；**仅表示发件域名认证链路对齐，绝不代表邮件正文内容、外部链接或附件绝对安全**。
  - **域名认证未通过（DMARC / DKIM / SPF）**（红色）：可信边界报告对应认证明确失败（正常转发导致仅 SPF 失败但对齐 DKIM 与 DMARC 通过时不误报）。
  - **发件域名不一致**（橙色）：认证域名与邮件 `From` 组织域不匹配。
  - **身份信息存疑**（橙色）：可信边界内存在相互冲突的认证结果、字段重复冲突或 SPF `softfail`。

## 2. 统一邮件处理资源消耗预算（`crates/mail-core/src/parser/budget.rs`）

所有外部不可信邮件均在 `mail-core` 内受集中预算约束，超限时自动安全降级为有界纯文本并在桌面端展示明确中文提示：

| 维度 | 预算指标 | 当前上限 | 超限处理 |
| --- | --- | --- | --- |
| **原始 MIME** | 单封原始字节 | `64 MiB` | 拒绝解析整封报文，返回错误提示 |
| **MIME 结构** | 最大嵌套深度 / 总分段数 / 编码嵌套 | `16` 层 / `256` 段 / `2` 层 | 截断解析，强制降级为受限纯文本阅读 |
| **正文与附件元数据** | 纯文本 / 可读文本 / 附件元数据条目 | `512 KiB` / `512 KiB` / `128` 项 | 通过 `text_prefix_bytes` 按需前缀解码并安全截断提示 |
| **HTML 输入与 DOM** | HTML 字节 / 树深度（通用 / 排版）/ 节点数 | `768 KiB` / `64`（排版 `48`） / `6,000` 节点 | 迭代栈计数熔断（零递归），降级有界纯文本并跳过 Ultralight |
| **锚点与链接** | 锚点节点 / 锚点深度 / 链接重写 / 外链清单 | `256` 节点 / `32` 层 / `512` 锚点 / `64` 链接 | 截断超出部分，保留前序链接去重与最高风险评级 |
| **CSS 样式** | 总字节 / 单内联属性 / 规则块 / 声明 / 单块声明 / 嵌套 / Token | `128 KiB` / `4 KiB` / `1,000` / `6,000` / `128` / `16` 层 / `64,000` | 拒绝复杂样式排版与浏览器高级样式，自动降级安全纯文本 |
| **图片与 SVG 解码** | 单图压缩 / 单边 / 单图 / 解码器分配 / **整封累计像素** | `2 MiB` / `3072 px` / `400 万` / `32 MiB` / **`1,200 万` px** | 跨内嵌图、SVG（`16` 个 / `512×512`）与远程图片共享总像素预算，超额省略后续图片 |
| **输出与流式/沙箱** | 排版输出 / 离线 HTML / 浏览器负载 / 分段保存 / 渲染作业 | `1 MiB` / `11 MiB` / `12 MiB` / `256 MiB`（`512 KiB` 块）/ `384 MiB`（5 秒） | 超限拒绝执行并安全回退，零孤儿进程、零盘残留 |

## 3. 处理外部不可信输入的依赖清单

Maru 通过根目录 `Cargo.toml`、`Cargo.lock` 与 `deny.toml` 精确锁定所有依赖版本，严禁引入 Chromium / Electron / Tauri / WebView 控件：

| 组件 / Crate | 当前锁定版本 | 处理的不可信输入 / 用途 |
| --- | --- | --- |
| `mail-parser` | `=1.0.2` | RFC 5322 邮件头、MIME 树、字符集与传输编码解码（配置为深度 16、256 段、编码嵌套 2） |
| `html5ever` / `markup5ever_rcdom` | `=0.40.1` | 不可信 HTML 文档树解析（外层迭代遍历严格限深限节点） |
| `ammonia` | `=4.2.5` | HTML 标签/属性白名单清洗（应用内阅读摘要与浏览器预览二次清洗） |
| `cssparser` | `=0.38.0` | CSS 词法分析、`@media` 与 `url()` 提取（外层 `CssBudget` 限制字节/规则/声明/嵌套/Token） |
| `image` | `=0.25.10` | 内嵌与远程 PNG/JPEG/GIF/WebP 尺寸预检与有界解码（单图 32 MiB、整封 12M px） |
| `resvg` | `=0.49.0` | 离线纯几何 SVG 光栅化（禁用外部资源引用、限制 `<use>` 展开与图层像素） |
| `async-imap` | `=0.12.0` | IMAP TLS/STARTTLS 协议交互与响应解析 |
| `lettre` | `=0.11.26` | SMTP TLS/STARTTLS 邮件投递（S7 已从 `0.11.24` 升级至修复 `RUSTSEC-2026-0665..0669` 的补丁版本） |
| `ureq` | `=3.5.2` | 受限 HTTPS 远程图片拉取（仅 443、公网 IP 校验、禁代理与自动重定向） |
| `rusqlite` | `=0.43.0` | 内置 SQLite 引擎（应用层 AES-256-GCM 加密、`secure_delete`、内存临时表） |
| `keyring` | `=3.6.3` | 操作系统原生凭据库托管账号凭据与数据库主密钥 |
| `serde_json` | `=1.0.157` | OAuth/草稿/配置/本地预览 JSON 序列化（S7 已从 `1.0.154` 升级至修复 `RUSTSEC-2026-0649/0650/0659` 的补丁版本） |
| `sha2` | `=0.11.3` | PKCE、SQLite 密钥派生/盲索引与 Ultralight 运行组件 SHA-256 校验 |
| `psl` / `psl-types` | `=2.1.280` / `=2.0.11` | 离线 Mozilla Public Suffix List（ICANN/PRIVATE/通配符/例外/IDN）静态域名后缀与组织域解析（`default-features = false`） |
| `Ultralight SDK` | `2.0.0-beta.3` (`windows-x64`) | 独立沙箱进程 `maru-render.exe` 离线 HTML 排版光栅化（受 `manifest.json` 校验） |

## 4. Ultralight SDK 清单与完整性校验

- 官方 SDK 文件列表、字节大小、SHA-256 摘要及许可文件（`EULA.txt`、`LICENSE.txt`、`NOTICES.md`）统一记录于 [`crates/mail-app/ultralight/manifest.json`](../crates/mail-app/ultralight/manifest.json)。
- 构建或打包校验：
  ```powershell
  # 构建并自动核对清单
  ./crates/mail-app/ultralight/build.ps1 -Sdk C:\SDK\Ultralight
  # 仅校验已准备好的发布目录
  ./crates/mail-app/ultralight/build.ps1 -VerifyOnly -Output target\release\ultralight
  ```
- 运行时启动校验：每次冷启动沙箱渲染进程前，[`sandbox/integrity.rs`](../crates/mail-app/src/backend/css_layout/ultralight/sandbox/integrity.rs) 通过 `FILE_FLAG_OPEN_REPARSE_POINT` 拒绝重解析点，核对 6 个官方运行时 DLL 与资源文件的精确大小与 SHA-256（热复用期间不重复计算）；同时验证 `maru-render.exe` 为非目录、非重解析点的有效 PE（`MZ` 头与尺寸边界）可执行文件。Release 构建通过 `build.rs` 在编译期将 `maru-render.exe` 的精确大小与 SHA-256 固化入 `mail-app.exe` 只读段（优先读取 `MARU_RENDER_SHA256`/`MARU_RENDER_SIZE` 或 `MARU_RENDER_BIN`，在 `scripts/security-release-check.ps1` 中强制启用 `MARU_REQUIRE_PINNED_HELPER=1`），不依赖同目录可篡改文本清单；任一校验失败（含 Release 未固定哈希）均严格 fail-closed 拒绝启动并回退纯文本阅读提示。开发构建（`debug_assertions`）在未传入固定哈希时允许本地调试辅助程序。
- 构建审计记录：`build.ps1 -WriteChecksumReport <path>` 可生成包含 SDK 与 `maru-render.exe` 大小/SHA-256 的 JSON 构建审计清单（仅作构建留档，不作为运行时信任根）。
- 后续升级 SDK 时，须同步更新 `build.ps1`、`CMakeLists.txt`、`manifest.json` 与许可文件，并重新执行沙箱探针与 100 MB 工作集复测。

## 5. 发布前安全检查流程

本地（兼容 Windows PowerShell 5.1 与 PowerShell 7）在仓库根目录运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/security-release-check.ps1
```

脚本依次执行并输出汇总报告：
1. `cargo fmt --all -- --check`
2. `cargo check -p mail-core --no-default-features --features mail-protocols --locked`
3. `cargo clippy --workspace -- -D warnings`
4. `cargo test --workspace --locked`
5. 源码敏感凭据与私钥静态扫描
6. Ultralight SDK `manifest.json` SHA-256 清单校验
7. `cargo build --release --locked -p mail-app` 与 Windows PE `Subsystem == 2`（GUI 子系统）检查
8. `cargo audit`（RustSec 漏洞库扫描）
9. `cargo deny --locked check`（`deny.toml` 漏洞、yanked、许可证、禁用 crate 与来源校验）

CI 自动化安全工作流位于 [`.github/workflows/security.yml`](../.github/workflows/security.yml)，遵循最小权限原则（`permissions: contents: read`），在 `windows-latest` 与 `ubuntu-latest` 双平台执行格式化、协议独立编译、严格 Clippy（`-D warnings`）、工作区测试及 Ultralight 清单校验，并使用带缓存的锁定版本 `cargo-audit` 与 `cargo-deny` CLI 执行依赖漏洞与策略审计。

## 6. Windows 安装、卸载与分发完整性策略（Goal R1）

- **白名单打包与零敏感数据**：[`scripts/build-windows-release.ps1`](../scripts/build-windows-release.ps1) 在独立 staging 目录仅复制白名单运行产物（`mail-app.exe`、`maru.ico`、`README.md`、`THIRD-PARTY-NOTICES.txt` 与经过 `manifest.json` 校验的 `ultralight/` 10 个核心/许可文件），打包前拒绝任何符号链接或目录联接，并禁止打包 `.env`、`*.sqlite*`、调试符号（`.pdb`）或凭据数据。
- **安装目录与数据目录隔离**：安装脚本 [`installer/windows/maru.iss`](../installer/windows/maru.iss) 默认安装到 `%LOCALAPPDATA%\Programs\Maru`（当前用户权限，无需提权），主动拒绝与 `%LOCALAPPDATA%\Maru`、`MARU_DATA_DIR` 或系统目录重叠的路径。
- **用户数据保护与优雅退出**：升级与普通卸载均不读取、导出、重新加密或删除用户数据库及系统凭据；通过 Windows Restart Manager 仅向当前实例发送 `WM_QUERYENDSESSION`/`WM_ENDSESSION` 优雅退出信号，绝不默认强杀正在投递或写草稿的进程；卸载时按可执行路径所有权核对后才移除 `HKCU` 的 `mailto` 与 `AppUserModelId` 注册，防止误删免安装版配置或用户自建文件。
- **发布数字签名状态与顺序**：当前测试版（`v0.1.0-beta.1`）尚未配置正式 Windows Authenticode 发布者签名证书，因此 SmartScreen 可能显示未知发布者警告。未来启用正式签名时须严格保持：1) 签名 `maru-render.exe` → 2) 编译并固化其 SHA-256 至 `mail-app.exe` → 3) 签名 `mail-app.exe` → 4) 生成并签名安装程序 → 5) 对最终产物生成 `SHA256SUMS.txt`。

## 7. 剩余安全边界与长期维护

- **Windows 发布签名与运行期边界**：`mail-app.exe` 已在 Release 编译期固化 `maru-render.exe` 哈希，但当前构建环境缺少正式发布者 Authenticode 代码签名证书（`Authenticode=NotSigned`），完整分发链路仍需依赖签名证书与安装目录最小权限控制；若同权限恶意进程在校验与进程启动瞬时之间竞争替换二进制，仍属于同权限 TOCTOU 边界。
- **macOS / Linux 内核沙箱与来源标记**：当前仅在 Windows 11 x64 完成 AppContainer + Job Object + NTFS MOTW + DACL + 工作集压测；非 Windows 平台仍待后续补充 Seatbelt / seccomp 与 `com.apple.quarantine` / `user.xdg.origin.url` 实机验证。
- **直接依赖维护状态**：`chrono 0.4.45` 存在上游未维护通告（`RUSTSEC-2026-0543`，非安全漏洞，亦为 `async-imap` 与 `i-slint-core` 传递依赖），后续长期演进中可评估替代方案。
- **持续审计**：每次发布或更新 `Cargo.lock` 后须重新执行 `scripts/security-release-check.ps1`，不得随意引入未经审计的 git/第三方源或大版本升级。
