# Maru 邮箱开发计划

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

- [x] 在阅读区选择附件保存位置，校验文件名并保护同名文件。
- [x] 写信支持添加和移除附件、显示单项和总大小、恢复草稿附件路径并发送混合 MIME。
- [x] 加入可配置轮询、离线状态、指数退避及休眠恢复探测。
- [x] 加入写邮件、回复、聚焦搜索及手动同步快捷键。
- [x] 为页面、后台命令、浏览器临时 HTML 及附件内存设置上限。
- [x] 在 Windows 通过工作区测试，补充 Release 配置与 README。
- [x] 核对最终 Windows Release 的大小、运行库、GUI 子系统并完成 5 分钟离线挂机采样。
- [ ] 在 macOS、Linux 编译并实机核验对话框、凭据与清理行为。
- [ ] 进行高 DPI、冷启动首屏时延及更长期跨平台性能复测。

## 遗留记录

M4 在 Windows 通过 `cargo test --workspace`（18 项单测，真实账号测试默认忽略）和 `cargo build --release`。Release 为 16,078,336 字节，PE 为 Windows GUI 子系统，仅依赖 Windows 系统 DLL。回环 TLS 自检核对了收发的附件字节、回复头、添加与移除、四组 Slint 快捷键和断线后自动恢复。该自检注入了文件选择路径，唤醒调度使用模拟时钟。实际系统对话框交互和跨平台实机验证保留复测。编译、运行和轮询变量见 [README.md](README.md)。

最终 Windows Release 使用约 3,000 封合成缓存邮件离线挂机 5 分钟，共采样 13 次。工作集为 27.18–27.70 MiB，低于 50 MB 目标。更长期挂机及真实邮箱负载列入复测。

M3 在 Windows 通过 `cargo check --workspace`、`cargo clippy --workspace` 和 `cargo test --workspace`（15 项单测）。使用独立的 TLS 测试证书和回环 IMAP/SMTP 验证连接测试、账号保存、收信、读信、消毒导出与清理、搜索、回复、另写新信、已读标记和移至废纸篓。重启后离线打开了缓存正文和附件列表，并恢复了草稿。邮件只提交给本地测试 SMTP。第三方真实服务商的参数与授权仍可通过桌面设置或 M1 手动测试验证。

M2 在 Windows 11 使用 5 份本地 EML 样例、模拟 IMAP 和持久 SQLite 缓存验证核心流程。正文搜索覆盖已下载的邮件，标题与发件人搜索覆盖全部缓存摘要。真实服务商验证继续使用 M1 的手动测试。桌面界面接入由 M3 跟踪。

M1 在 Windows 11 通过 `cargo clippy -p mail-core -- -D warnings`、`cargo test -p mail-core`（9 项单测）和 `cargo test --workspace --locked`（10 项单测）。真实收发测试默认忽略，等待配置测试账号后手动执行。应用密码和调用方提供的 XOAUTH2 令牌均可用于相应认证方式，令牌获取和续期由调用方负责。

2026-11-27，Windows 11 x64，Rust 1.100.0 MSVC。通过 `cargo check --workspace`、`cargo test --workspace`（2 项单测）及单独启用 `mail-services` 的编译检查。后者对尚待接入的依赖给出未使用提示。Release 可执行文件的 PE 子系统为 Windows GUI。

发布版实测从五封邮件中按“图书馆”筛到一封，单击后显示对应正文；切到空草稿箱后列表和旧预览均清空。关闭窗口后进程退出。搜索和阅读后保持前台静置，间隔一秒采样三次，Windows 工作集均为 44,670,976 字节（44.7 MB）。

跨平台运行与完整客户端的内存验收在 M4 跟踪。
