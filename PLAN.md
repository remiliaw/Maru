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
- [x] 发布版嵌入多尺寸图标和版本资源，README 提供 ZIP 打包及当前用户协议注册说明。
- [x] 新增隔离的万封 SQLite 压测，覆盖真实首屏列表、关键词查询和会话聚合。
- [x] 核对缓存边界。SQLite 页缓存设为约 4 MiB，查询临时表可落盘。邮件列表与会话历史各保留一页 80 条，批处理上限 500 封，待处理邮件链接上限 8 个，原版与图片临时输出共保留 12 个。每次同步最多暂存 2,000 个增量邮件头及最近 10,000 个缓存 UID 的标志，原始 MIME 单封上限 64 MiB。

Windows 11 Build 26300，Intel Core i5‑1135G7。使用 Release 版测试程序向临时 SQLite 写入 10,000 封邮件、2,500 个会话，种子写入用时 74.894 ms。每次读取 80 条，样本为 21 轮。首轮指同一工作进程写入种子后的首次查询。

| 查询 | 首轮 | 中位数 | p95 |
| --- | ---: | ---: | ---: |
| 首屏列表 | 0.446 ms | 0.470 ms | 0.510 ms |
| 关键词搜索（SQLite LIKE） | 2.542 ms | 2.879 ms | 4.011 ms |
| 会话聚合 | 45.123 ms | 48.239 ms | 53.785 ms |

复跑命令与协议注册方式见 [README.md](README.md)。测试路径为 [万封邮件基准](crates/mail-core/src/storage/benchmark.rs)、[链接解析](crates/mail-app/src/mailto.rs) 和 [单实例转发](crates/mail-app/src/instance.rs)。

最终 Windows Release 为 **18,888,192 字节（18.01 MiB）**。PE 子系统为 Windows GUI，含 Maru 图标组和文件版本 0.1.0。使用同规模的独立离线配置每秒采样，共 15 次，工作集 34.61–34.80 MiB，私有内存 13.25–13.46 MiB，句柄数为 253。该数据是短时驻留基线。

Windows 原生测试读回 DWM 的 Mica 类型及深色标题栏标志。分别由命令行冷启动和向已有进程转交 `mailto:`，核对了收件人、百分号解码、换行与草稿隔离，且次实例正常退出。协议注册步骤记录在 README，验收通过直接启动命令完成。

`cargo clippy --workspace -- -D warnings`、`cargo test --workspace` 与 `cargo build --release` 均通过。47 项默认测试通过，3 项按默认设置跳过，万封压测已单独通过。

### M8.2 · Fluent 界面评审验收（已完成）

- [x] 固定账号弹窗的标题和操作底栏，仅滚动表单。测试未通过时持续显示保存条件，删除账号独立分区并保留二次确认。
- [x] 整理左栏账号、写信和文件夹导航。收紧中栏搜索、筛选与虚拟邮件列表，为长文本及滚动条预留空间。
- [x] 阅读区将回复和转发放在一排，其他命令移入更多操作菜单。主题最多两行，完整主题保留在可访问名称中。
- [x] 统一弹窗边框、输入框高度和选中态，调整写信操作顺序、账号状态点及发件箱空状态。
- [x] 使用 Slint 软件渲染器核对浅色与深色、100% 与 125% 缩放，覆盖最小窗口、高级设置滚动、长文本和阅读工具栏菜单。

- [x] 工作区检查、工作区测试和发布构建通过。用隔离数据目录验证 Windows Release 能打开主窗口并正常退出。

### 发布与长期运行后续验收

- [ ] 打包并验证 Windows、macOS 和 Linux 发布产物。
- [ ] 核对系统托盘、通知身份、原生文件对话框和卸载后的本地数据策略。
- [ ] 记录冷启动、高 DPI、待机恢复和长期后台资源基线。
- [ ] 建立版本升级、迁移回退和发布验证流程。

## 遗留记录

M4 在 Windows 通过 `cargo test --workspace`（18 项单测，真实账号测试默认忽略）和 `cargo build --release`。Release 为 16,078,336 字节，PE 为 Windows GUI 子系统，仅依赖 Windows 系统 DLL。回环 TLS 自检核对了收发的附件字节、回复头、添加与移除、四组 Slint 快捷键和断线后自动恢复。该自检注入了文件选择路径，唤醒调度使用模拟时钟。实际系统对话框交互和跨平台实机验证保留复测。编译、运行和轮询变量见 [README.md](README.md)。

最终 Windows Release 使用约 3,000 封合成缓存邮件离线挂机 5 分钟，共采样 13 次。工作集为 27.18–27.70 MiB，低于 50 MB 目标。更长期挂机及真实邮箱负载列入复测。

M3 在 Windows 通过 `cargo check --workspace`、`cargo clippy --workspace` 和 `cargo test --workspace`（15 项单测）。使用独立的 TLS 测试证书和回环 IMAP/SMTP 验证连接测试、账号保存、收信、读信、消毒导出与清理、搜索、回复、另写新信、已读标记和移至废纸篓。重启后离线打开了缓存正文和附件列表，并恢复了草稿。邮件只提交给本地测试 SMTP。第三方真实服务商的参数与授权仍可通过桌面设置或 M1 手动测试验证。

M2 在 Windows 11 使用 5 份本地 EML 样例、模拟 IMAP 和持久 SQLite 缓存验证核心流程。正文搜索覆盖已下载的邮件，标题与发件人搜索覆盖全部缓存摘要。真实服务商验证继续使用 M1 的手动测试。桌面界面接入由 M3 跟踪。

M1 在 Windows 11 通过 `cargo clippy -p mail-core -- -D warnings`、`cargo test -p mail-core`（9 项单测）和 `cargo test --workspace --locked`（10 项单测）。真实收发测试默认忽略，等待配置测试账号后手动执行。应用密码和调用方提供的 XOAUTH2 令牌均可用于相应认证方式，令牌获取和续期由调用方负责。

2026-11-27，Windows 11 x64，Rust 1.100.0 MSVC。通过 `cargo check --workspace`、`cargo test --workspace`（2 项单测）及单独启用 `mail-services` 的编译检查。后者对尚待接入的依赖给出未使用提示。Release 可执行文件的 PE 子系统为 Windows GUI。

发布版实测从五封邮件中按“图书馆”筛到一封，单击后显示对应正文；切到空草稿箱后列表和旧预览均清空。关闭窗口后进程退出。搜索和阅读后保持前台静置，间隔一秒采样三次，Windows 工作集均为 44,670,976 字节（44.7 MB）。

跨平台运行与完整客户端的内存验收在 M4 跟踪。
