# Maru 邮箱

Maru 是使用 Rust、Slint 和 Fluent 控件的原生桌面邮箱。它把文件夹和邮件列表保存在 SQLite 中，在网络断开时仍可浏览已下载的正文。复杂 HTML 邮件会降级为可选中的原生文本，也可以用默认浏览器查看消毒后的原版。

## 编译和启动

使用 Rust 1.98 或更新版本。Windows 需要 Visual Studio C++ 构建工具和 Windows SDK，macOS 需要 Xcode 命令行工具。Linux 需安装 C 构建工具、OpenSSL、D-Bus 和 Wayland 开发库，以及可用的桌面会话和 XDG Desktop Portal 文件选择器。

```powershell
cargo run --locked -p mail-app
cargo test --workspace
cargo build --release
```

Windows Release 文件为 `target/release/mail-app.exe`。它使用 Windows GUI 子系统，静态包含 SQLite 与 MSVC C 运行库。

## 首次使用

1. 选择「添加邮箱账号」，填写邮箱、IMAP/SMTP 地址、端口和服务商提供的应用密码或授权码。按服务商要求勾选 STARTTLS。
2. 点击「测试连接」，通过 IMAP 和 SMTP 检查后保存。授权码存入系统凭据库。打开文件夹后可搜索主题、发件人或已缓存的正文。
3. 在阅读窗格点击附件，选择保存位置。已存在的同名文件会被保留。在写信窗格可一次选择多个附件，并单独移除。每封邮件最多 12 个附件，合计最多 16 MiB。草稿保留文件路径，发送前请保留这些文件。单封传入原文的读取上限为 64 MiB。
4. 在主窗口使用 `Ctrl+N` 写邮件、`Ctrl+R` 回复当前邮件、`Ctrl+F` 聚焦搜索、`F5` 手动同步。后台会轮询收件箱及当前文件夹，断线后逐步延长重试间隔。

## 环境变量

| 变量 | 用途 |
| --- | --- |
| `MARU_DATA_DIR` | 指定本地 SQLite 目录。Windows 默认 `%LOCALAPPDATA%\Maru`，macOS 默认 `~/Library/Application Support/Maru`，Linux 默认 `${XDG_DATA_HOME:-~/.local/share}/maru`。 |
| `MARU_SYNC_SECONDS` | 成功同步后的轮询间隔，默认 180 秒。接受 1 至 3600 秒。断线后按 5 秒起步、最长 300 秒指数退避，长时间暂停后立即探测。 |

如需用自己的邮箱手动跑协议集成测试，可在项目根目录的 `.env` 填写 `MAIL_IMAP_HOST`、`MAIL_SMTP_HOST`、`MAIL_USER` 和 `MAIL_PASS`，然后运行：

```powershell
cargo test -p mail-core --test real_mail real_mail_round_trip -- --ignored --exact
```

该测试会向自己的邮箱发送一封验证邮件。其他 TLS、端口和协议认证配置见 [PLAN.md](PLAN.md)。
