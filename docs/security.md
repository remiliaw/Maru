# Maru 安全架构与发布检查指南

[返回首页](../README.md) · [构建与配置](guide.md) · [开发计划](../PLAN.md)

本文档汇总 Maru 邮箱客户端在 Goal S1–S7 阶段建立的纵深防御体系、统一资源消耗预算、第三方组件清单与发布前安全检查流程。

## 1. S1–S7 安全架构总览

| 阶段 | 安全域 | 核心控制措施 |
| --- | --- | --- |
| **S1** | 账号凭据与服务器绑定 | 系统凭据库（`keyring`）按账号双分区存储凭据与服务器信任绑定（ID、邮箱、用户名、主机、端口、TLS 模式、认证方式、OAuth2 服务商）；`Secret` 析构 `zeroize` 清零；OAuth2 PKCE S256 + `state` + 锁保护原子切换。 |
| **S2** | 浏览器原版预览与远程资源隔离 | 临时 IPv4 回环监听（随机端口、256 位令牌、CSP nonce、最长 5 分钟、磁盘零临时文件）；`SessionPictures` 仅允许 HTTPS 443 公网域名/IP，禁止重定向与代理；脚本限定在无网 `srcdoc` + 限时 Blob Worker 内输出受限纯文本；外链在父页单列确认后打开。 |
| **S3** | Ultralight 操作系统级沙箱 | Windows 使用零能力 AppContainer（`Maru.Ultralight.Renderer.v1`）、Job Object（`KILL_ON_JOB_CLOSE`、`ActiveProcessLimit = 1`、384 MiB 内存上限、UI 限制）、显式句柄白名单、禁止子进程与动态代码缓解策略及最小环境块；拒绝目录联接/重解析点；失败严格 fail-closed 回退纯文本。 |
| **S4** | 附件安全与来源标记 | `AttachmentAssessment` 识别高危扩展名、双扩展名、空白/点号填充、MIME 冲突；`safe_filename` / `display_filename` 剥离 BiDi/RLO 与路径穿越字符；Windows NTFS 下在原子重命名前写入 `Zone.Identifier`（`ZoneId=3`）并调用 `IAttachmentExecute::Save()`（严禁 `Execute()`）。 |
| **S5** | 反钓鱼与发件人/链接保护 | 主题与显示名 BiDi 控制符净化、显示名冒充邮箱与 `Reply-To` 不一致告警、RFC 3492 Punycode 解码与同形域名检测、基于 `TrustBoundary` 的防伪造 `Authentication-Results` 截断解析、悬停/弹窗链接对比与账号隔离 `known_contacts` 陌生发件人联动。 |
| **S6** | 本地缓存加密与权限生命周期 | SQLite 应用层 AES-256-GCM 透明加密（Windows CNG / Linux OpenSSL / macOS CommonCrypto），独立随机 96 位 Nonce + 表/列/行级 AAD，HMAC-SHA256 盲索引，256 位随机主密钥按库路径隔离托管于系统凭据库；目录/文件收紧至当前用户与 `SYSTEM`（Unix `0700`/`0600`），启用 `secure_delete` 与内存临时表，支持保留天数与一键安全清缓存。 |
| **S7** | 资源消耗预算与供应链完整性 | 集中化 8 维邮件处理资源预算（MIME/DOM/CSS/图片像素/SVG/流式大小）与安全纯文本降级提示；`deny.toml` + `cargo-audit` + `cargo-deny` + CI 安全工作流 + 一键发布检查脚本；Ultralight SDK 2.0.0-beta.3 清单与启动前 fail-closed SHA-256 校验。 |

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
- 运行时启动校验：每次冷启动沙箱渲染进程前，[`sandbox/integrity.rs`](../crates/mail-app/src/backend/css_layout/ultralight/sandbox/integrity.rs) 通过 `FILE_FLAG_OPEN_REPARSE_POINT` 拒绝重解析点，核对 6 个官方运行时 DLL 与资源文件的精确大小与 SHA-256（热复用期间不重复计算）；任一校验失败均严格 fail-closed 拒绝启动并回退纯文本阅读提示。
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

CI 自动化安全工作流位于 [`.github/workflows/security.yml`](../.github/workflows/security.yml)。

## 6. 剩余安全边界与长期维护

- **macOS / Linux 内核沙箱与来源标记**：当前仅在 Windows 11 x64 完成 AppContainer + Job Object + NTFS MOTW + DACL + 工作集压测；非 Windows 平台仍待后续补充 Seatbelt / seccomp 与 `com.apple.quarantine` / `user.xdg.origin.url` 实机验证。
- **直接依赖维护状态**：`chrono 0.4.45` 存在上游未维护通告（`RUSTSEC-2026-0543`，非安全漏洞，亦为 `async-imap` 与 `i-slint-core` 传递依赖），后续长期演进中可评估替代方案。
- **持续审计**：每次发布或更新 `Cargo.lock` 后须重新执行 `scripts/security-release-check.ps1`，不得随意引入未经审计的 git/第三方源或大版本升级。
