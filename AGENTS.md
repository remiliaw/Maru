# AGENTS.md - Slint + Rust 轻量跨平台邮箱客户端开发规范

## 1. 核心目标与硬约束
- 目标：构建一款启动快、常驻工作集低于 100 MB（包含阅读复杂邮件时的正文渲染）、跨平台（Windows 11 优先，兼容 macOS/Linux）、外观对齐 WinUI 3（Fluent Design）的轻量桌面邮箱客户端。
- **严禁引入 Chromium / Electron / Tauri / 系统 WebView 控件依赖**（正文图文排版仅允许通过可选的独立 Ultralight 辅助进程 `ultralight/maru-render` 离线光栅化，缺失或超限时自动回退到可读文本）。
- 复杂 HTML 邮件采用分层安全阅读策略：
  1. 应用内阅读：优先通过独立 Ultralight 辅助进程对离线清洗后的 HTML 分段排版绘制，无阅读器或超限时回退为 Slint 原生结构化正文。远程图片默认占位，可由用户为当前阅读会话确认加载受限的 HTTPS 图片（经 `SessionPictures` 按会话复用，不跨邮件保留、不落盘缓存）；
  2. 提供「在浏览器中查看原版」按钮：默认用 `html5ever` 与 `ammonia` 生成静态正文，禁用邮件脚本、内联事件与远程图片，通过短期本地 IPv4 回环监听提供预览页（随机端口与 256 位访问令牌、最长 5 分钟、磁盘零临时文件，切信/切账号/重开/退出/超时自动撤销）。预览页提示加载远程图片和运行邮件脚本的风险，允许用户对当前邮件分别确认或一次启用；脚本仅能在隔离沙箱 iframe 的限时 Blob Worker 内运行并仅输出受限纯文本，外链由父页单列确认打开。

## 2. 架构强制分层（Cargo Workspace）
- `crates/mail-core`：纯 Rust 业务逻辑（IMAP/SMTP 协议、MIME 解析、HTML 清洗降级、SQLite 缓存、凭据管理、后台同步服务）。**严禁依赖 `slint`**，必须能独立通过单元测试。
- `crates/mail-app`：Slint 桌面壳与界面层（`.slint` 声明式界面 + Rust 胶水代码）。
- **UI 与后台通信铁律**：
  - Slint 界面句柄非 `Send`，严禁在异步任务中直接持有 `AppWindow`。
  - UI → 后台：所有用户操作通过 `tokio::sync::mpsc` 发送强类型 `BackendCommand` 枚举，严禁在 UI 回调里执行同步网络或数据库 I/O。
  - 后台 → UI：后台 Worker 仅持有 `slint::Weak<AppWindow>`，通过 `ui_weak.upgrade_in_event_loop(...)` 将状态更新回传主线程。
  - 优先采用 **Actor / 独立 Worker + 消息通道** 管理 IMAP 连接与 SQLite 连接，禁止跨 `.await` 持有 `std::sync::Mutex` 或 `Arc<Mutex<...>>`。
- **列表性能要求**：邮件列表必须使用 Slint `ListView` + `ModelRc<MailRow>`（主线程维护 `Rc<VecModel<MailRow>>`）实现虚拟化渲染，禁止把大量邮件一次性平铺进 `VerticalBox`。

## 3. UI 视觉规范（WinUI 3 / Fluent 风格）
- `crates/mail-app/build.rs` 必须通过 `slint_build::CompilerConfiguration::new().with_style("fluent".into())` 强制启用 Fluent 风格。
- 布局遵循现代桌面三栏结构：左侧导航栏（账号/文件夹/写信按钮，约 200px）+ 中间邮件列表栏（搜索框 + 紧凑卡片列表，约 320px）+ 右侧阅读预览区（主题头、发件人、操作栏、正文与附件栏）。
- 视觉保持克制、留白合理、字号层级清晰，支持跟随系统或手动切换浅色 / 深色主题；Windows Release 构建需启用 `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` 隐藏控制台黑框。

## 4. 安全与编码红线
- 生产代码禁止随意使用 `.unwrap()` / `.expect()`；`mail-core` 使用 `thiserror` 定义清晰错误枚举，应用入口用 `anyhow` 聚合。
- 严禁在源码、日志或测试用例中硬编码邮箱密码、授权码或 Token；真实凭据一律通过系统凭据库（`keyring`）存储，本地联调配置只从 `.gitignore` 忽略的 `.env` 读取。
- 所有写盘文件名（如附件保存）必须过滤路径穿越字符（`../`、非法路径符）。

## 5. 最小改动与 3 次报错熔断规则（最高优先级）
- **先查实际 API 再写代码**：调用 `slint`、IMAP/SMTP、`mail-parser`、`rusqlite` 等外部库前，若对当前版本接口不确定，必须先查看 `Cargo.lock` 与本地 crate 源码/声明确认真实签名，禁止凭记忆反复瞎猜。
- **3 次编译/测试失败立即熔断**：同一个编译报错、借用检查报错、`.slint` 语法报错或测试失败连续尝试修复 **超过 3 次** 仍未通过时，**立即停止修改**，向用户汇报：1) 报错根因与涉及文件；2) 2 个备选修复方案；等待确认后再继续。
- **最小改动与增量验证**：每次 Goal 只完成当前指定范围，禁止重构无关代码或擅自升级依赖大版本。日常验证优先跑 `cargo check -p <crate>` 和定点单测，仅在 Goal 收尾时执行全量 `cargo test --workspace`。
- 每完成一个 Goal，必须同步更新根目录 `PLAN.md` 的进度勾选与遗留记录。
