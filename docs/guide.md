# Maru 构建与配置指南

[返回首页](../README.md) · [安全架构](security.md) · [开发计划](../PLAN.md)

如果你已经拿到了完整的 Windows 程序包，直接运行 `mail-app.exe` 即可。下面的构建步骤适合想从源码运行或修改 Maru 的人。

## 编译和启动

使用 Rust 1.98 或更新版本。Windows 需要 Visual Studio C++ 构建工具和 Windows SDK，macOS 需要 Xcode 命令行工具。Linux 需安装 C 构建工具、OpenSSL、D-Bus 和 Wayland 开发库，以及可用的桌面会话和 XDG Desktop Portal 文件选择器。

```powershell
cargo run --locked -p mail-app
cargo test --workspace
cargo build --release
```

没有安装阅读器时，阅读区会回退到可读文本。要查看图文排版，请继续构建下方的阅读器。

Windows Release 文件为 `target/release/mail-app.exe`。它使用 Windows GUI 子系统，静态包含 SQLite 与 MSVC C 运行库。

### 构建 Ultralight 阅读器

从 [Ultralight 官网](https://ultralig.ht/download/) 下载 Windows x64 SDK 2.0.0-beta.3，解压后在仓库根目录运行以下命令，将示例路径换成 SDK 目录。脚本需要 MSVC C++20 工具链。

```powershell
./crates/mail-app/ultralight/build.ps1 -Sdk C:\SDK\Ultralight
cargo build --release --locked -p mail-app
```

程序会查找同级目录下的 `ultralight/maru-render.exe`。脚本同时复制 SDK 的 DLL、资源和许可文件。调试版可指定 `-Output target/debug/ultralight`。仅运行 Cargo 不会下载 SDK。

Windows 11 上启动 `maru-render.exe` 时，Maru 会自动通过零能力 AppContainer、Job Object（禁派生子进程、384 MiB 内存上限与 UI 隔离）、显式句柄白名单与最小环境块进行隔离，并按需为 `ultralight/` 及其直接 DLL、`assets/resources` 授予非继承的只读/执行权限。请勿将 `ultralight` 目录或其核心文件设为符号链接或目录联接（Junction），否则沙箱会按 fail-closed 原则拒绝启动并回退为纯文本阅读。

也可使用 CMake 3.20+ 和对应平台的 SDK 构建。将输出的整个 `ultralight` 目录复制到客户端可执行文件旁，非 Windows 平台使用文件名 `maru-render`。目前只在 Windows x64 验证过运行效果。

```sh
cmake -S crates/mail-app/ultralight -B target/renderer-build -DCMAKE_PREFIX_PATH=/path/to/Ultralight -DCMAKE_BUILD_TYPE=Release
cmake --build target/renderer-build --config Release
```

Windows 发布目录准备好后，可在项目根目录运行以下测试。默认工作区测试覆盖辅助程序缺失的处理，指定测试程序后还会验证 HTML、纯文本、主题和缩放切换、阅读器挂起与恢复。

```powershell
python crates/mail-app/ultralight/smoke.py
cargo test -p mail-app --locked reader_scroll_loads -- --ignored
$env:MARU_TEST_RENDERER = (Resolve-Path target/release/ultralight/maru-render.exe).Path
cargo test -p mail-app --locked aggregate_reply
Remove-Item Env:MARU_TEST_RENDERER
```

## Google 邮箱 OAuth2 登录

1. 在 Google Cloud Console 创建类型为「桌面应用」的 OAuth 客户端。如果应用面向外部用户且处于测试状态，把要登录的 Gmail 账号加入测试用户。
2. 在 Maru 数据目录创建纯文本 `.env`。Windows 默认路径为 `%LOCALAPPDATA%\Maru\.env`，设置了 `MARU_DATA_DIR` 时使用该目录。将 Google 客户端信息填入以下变量。

   ```dotenv
   MARU_GOOGLE_CLIENT_ID=你的桌面应用客户端ID
   MARU_GOOGLE_CLIENT_SECRET=你的桌面应用客户端密钥
   ```

3. 在账号弹窗选择 Gmail 和「Google OAuth2」，点击「在浏览器中登录授权」。如果启动进程已经设置客户端 ID，Maru 优先使用该进程的客户端配置。

Maru 使用系统浏览器、PKCE 和本机回调。Gmail 的 IMAP 和 SMTP 需要完整邮箱授权范围，公开分发时请遵循 Google 的验证要求。[Google 桌面应用授权](https://developers.google.com/identity/protocols/oauth2/native-app) · [Gmail IMAP/SMTP OAuth](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol)

## 环境变量

| 变量 | 用途 |
| --- | --- |
| `MARU_DATA_DIR` | 指定本地 SQLite 目录。Windows 默认 `%LOCALAPPDATA%\Maru`，macOS 默认 `~/Library/Application Support/Maru`，Linux 默认 `${XDG_DATA_HOME:-~/.local/share}/maru`。 |
| `MARU_CACHE_MB` | 正文和内嵌缩略图共用的磁盘缓存上限，默认 256 MiB。 |
| `MARU_CACHE_DAYS` | 本地离线正文与内嵌缩略图保留天数（`0` 为不限），默认以界面「本地缓存与隐私」设置持久化为准；设置后会按邮件时间自动清理超期正文（不删除账号、草稿和发件箱）。 |
| `MARU_SYNC_SECONDS` | 成功同步后的轮询间隔，默认 180 秒。接受 1 至 3600 秒。断线后按 5 秒起步、最长 300 秒指数退避，长时间暂停后立即探测。 |
| `MARU_WINDOWS_APP_ID` | Windows 打包版本可指定已注册的通知应用标识。便携版使用系统自带通知标识，Windows 可能显示 PowerShell 为来源。 |

如需用自己的邮箱手动跑协议集成测试，可在项目根目录的 `.env` 填写 `MAIL_IMAP_HOST`、`MAIL_SMTP_HOST`、`MAIL_USER` 和 `MAIL_PASS`，然后运行：

```powershell
cargo test -p mail-core --test real_mail real_mail_round_trip -- --ignored --exact
```

该测试会向自己的邮箱发送一封验证邮件。其他 TLS、端口和协议认证配置见 [PLAN.md](../PLAN.md)。

## 发信和附件

每封邮件最多添加 12 个附件，合计不超过 16 MiB。草稿只记录本地附件的路径，发送前请保留原文件。

发送后可在「发件箱」查看状态。如果提示投递结果未知，先确认对方是否已经收到，再决定是否重试，以免重复发送。部分服务商会自动保存已发送邮件。如果同一封邮件出现两次，可以在账号设置里勾选「关闭 Maru 的已发送留底」。

## 同步、附件和缓存

正文下载和后台同步分别使用独立的 IMAP 请求队列。每个客户端最多保留两条只读连接，空闲 45 秒后释放。复用的连接失效时，Maru 会在原有超时范围内重新登录并重试一次只读操作。修改已读状态、移动、删除和保存已发送副本时使用新连接，连接层不会自动重复这些写操作。

在手机或网页端删除、移动邮件后，Maru 在同步原文件夹时核对服务器上的邮件编号。只有服务器明确确认邮件已不在原文件夹时，才清除该文件夹内相应的本地记录。服务器拒绝查询或返回不明确的结果时，本地记录会保留。移动后的邮件在目标文件夹下一次同步时显示。

每轮最多核对一个文件夹内的 10,000 封缓存邮件。超过上限后，最近 8,000 封每轮检查，较早的邮件每轮最多检查 2,000 封，因此旧邮件的变动可能需要多轮同步才能显示。

### 附件和离线缓存

首次打开未缓存的邮件时，Maru 查询 IMAP `BODYSTRUCTURE`。对于常见的 mixed、alternative 和 related 嵌套结构，优先读取邮件头、各段 MIME 头、正文和内嵌资源。符合条件的附件只记录服务器分段位置。Base64 大小按编码长度估算，界面用“约”标注。点击保存时按 512 KiB 分块读取、解码到目标目录的临时文件，成功后才保存到指定文件名，不覆盖同名文件。单段编码数据上限为 256 MiB。转发时只有所选附件都有分段信息才能按段下载，实际解码后仍检查 16 MiB 发送上限。

旧缓存缺少分段信息、服务器拒绝结构查询、复杂嵌套或正文预览预算超过 8 MiB 时可能需要整封读取。分段下载中途遇到错误会丢弃不完整文件。可运行以下离线测试验证大附件和十万封邮件列表。

```powershell
cargo test -p mail-core --locked large_attachment_stream -- --ignored
cargo test -p mail-core --release --locked mailbox_100000 -- --ignored --nocapture
```

正文、HTML 和内嵌缩略图默认共用 256 MiB 磁盘缓存。启动前可设置进程环境变量 `MARU_CACHE_MB`，例如 PowerShell 中使用 `$env:MARU_CACHE_MB = '512'`；也可在左侧「本地缓存与隐私」中设置正文保留期限（或用 `MARU_CACHE_DAYS` 覆盖，如 `$env:MARU_CACHE_DAYS = '30'`）。超限或超期时仅清理可重新拉取的正文与内嵌缩略图，邮件头、标记、附件元数据、草稿、发件箱和已另存的文件均保留。如需立即抹除全部本地邮件缓存，可在「本地缓存与隐私」中点击「清除全部本地缓存」（会完整保留账号配置、系统凭据、数据库加密密钥、草稿与待发送发件箱任务，并执行数据库安全擦除与压缩）。

### 本地缓存加密与目录权限

本地 `mail.sqlite` 中的邮件正文、HTML、内嵌图片、邮件头、草稿、发件箱待投递 MIME、附件名、认证轨迹及账号配置均使用 AES-256-GCM 透明加密存储，随机主密钥按数据目录路径隔离并由系统凭据库（`keyring`）托管；应用数据目录与数据库文件在 Windows 上会收紧为仅当前用户与 `SYSTEM` 可访问（拒绝目录联接/重解析点），在 macOS/Linux 上强制 `0700`/`0600` 权限，并启用 SQLite `secure_delete` 与内存临时表以避免明文残留。若系统凭据库中缺失对应密钥或校验失败，Maru 会拒绝覆盖原有缓存并提示排查与安全重置指引。

### 连续阅读测试

在 Windows 上先构建 Ultralight 阅读器并关闭 Maru，然后从仓库根目录用 PowerShell 7 运行以下脚本。

```powershell
./crates/mail-app/ultralight/measure-reader.ps1
# 连续切换 2,400 次
./crates/mail-app/ultralight/measure-reader.ps1 -Rounds 40
```

脚本使用 Release 测试程序、临时 SQLite 邮箱和 Slint 软件绘制窗口，依次打开 20 封纯文本、20 封短图文和 20 封长图文。每封邮件均经实际 Ultralight 辅助进程排版。每次运行的帧耗时、错误日志和工作集采样保存在 `target/reader-run-*/` 下。

`working-set.csv` 中 `time` 为毫秒，`frame` 为最近完成的帧号，第 60 × Rounds 帧包含保留最后一封邮件的 3.4 秒观察期，下一帧代表清空阅读区后的观察阶段。`helperId` 为采样时的辅助进程编号，0 表示未检测到。`main`、`helper` 和 `combined` 分别记录测试主进程、辅助进程和二者合计工作集，单位为字节。`privateBytes` 只记录主进程私有内存。采样可能漏掉瞬时峰值，相加也可能重复计算共享页。测试不包含真实邮箱网络延迟和桌面合成器开销。

## Windows 11 打包、安装与协议注册

使用 Rust MSVC 工具链、带 Windows SDK 的 Visual Studio Build Tools 与 [Inno Setup 6](https://jrsoftware.org/isinfo.php)（当前用户范围安装即可）进行发布打包。版本号以根目录 `Cargo.toml` 的 `[workspace.package].version` 为单一来源，构建脚本会自动映射到 Windows PE / 安装器数值版本（如 `0.1.0-beta.1` → `0.1.0.2001`）。

### 一键构建 Windows 安装包与免安装版

```powershell
# 完整执行安全检查、Release 主程序构建（固化 maru-render.exe SHA-256）、白名单 staging、打包与校验和生成
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1
```

产物输出至 `dist/v<version>/`（已加入 `.gitignore`，不提交至源码仓库）：
- `Maru-<version>-Windows-x64-Setup.exe`（Inno Setup 6 当前用户安装版）
- `Maru-<version>-Windows-x64-Portable.zip`（免安装便携版）
- `SHA256SUMS.txt`

### 隔离安装与卸载测试

```powershell
# 在临时目录与独立测试 HKCU 命名空间执行生命周期验证（绝不触碰真实 %LOCALAPPDATA%\Maru）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-windows-installer.ps1
```

### 手动编译与协议注册（免安装版参考）

```powershell
cargo clippy --workspace --locked
cargo test --workspace
cargo build --release --locked
```

发布构建使用 Thin LTO、单代码生成单元、尺寸优化和符号剥离。可执行文件包含 Maru 多尺寸图标与产品版本资源。发布时需核对 SDK 的分发许可，并将 `target/release/mail-app.exe`、`README.md`、`THIRD-PARTY-NOTICES.txt` 和完整的 `ultralight` 子目录一起打包。打包前请运行 `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/security-release-check.ps1` 完成格式、测试、漏洞扫描与 Ultralight 清单 SHA-256 校验（详见[安全架构指南](security.md)）。

Windows 安装版会在安装时自动在 `HKCU` 注册 `mailto` 协议候选项及 `Maru.Mail.Desktop` 通知应用标识（`AppUserModelID`），并在卸载时按归属校验精确清理；免安装版**不会**自动写入注册表。若使用免安装版且需要将其加入当前 Windows 用户的默认应用候选项，可将免安装版解压到固定路径后，从含 `mail-app.exe` 的目录运行以下 PowerShell 代码。

Windows 11 22H2 起，系统可对原生窗口框架绘制 Mica。Slint 软件渲染的内容区使用 Fluent 纯色。旧系统或 DWM 拒绝材质时，应用继续使用 Fluent 纯色。主题菜单的手动浅色或深色可直接指定标题栏颜色。[Microsoft DWM 背景材质文档](https://learn.microsoft.com/en-us/windows/win32/api/dwmapi/ne-dwmapi-dwm_systembackdrop_type)

```powershell
$maruExe = (Resolve-Path -LiteralPath '.\mail-app.exe').Path
$maruClass = 'HKCU:\Software\Classes\Maru.Mailto'
$maruCommand = Join-Path $maruClass 'shell\open\command'
$maruIcon = Join-Path $maruClass 'DefaultIcon'
$maruCaps = 'HKCU:\Software\Maru\Capabilities'
$maruAssociations = Join-Path $maruCaps 'URLAssociations'
$maruRegistered = 'HKCU:\Software\RegisteredApplications'

New-Item -Path $maruCommand, $maruIcon, $maruAssociations, $maruRegistered -Force | Out-Null
Set-Item -LiteralPath $maruClass -Value 'Maru 邮件链接'
New-ItemProperty -LiteralPath $maruClass -Name 'URL Protocol' -Value '' -Force | Out-Null
Set-Item -LiteralPath $maruCommand -Value ('"{0}" "%1"' -f $maruExe)
Set-Item -LiteralPath $maruIcon -Value ('"{0}",0' -f $maruExe)
New-ItemProperty -LiteralPath $maruCaps -Name 'ApplicationName' -Value 'Maru' -Force | Out-Null
New-ItemProperty -LiteralPath $maruCaps -Name 'ApplicationDescription' -Value 'Maru 桌面邮箱' -Force | Out-Null
New-ItemProperty -LiteralPath $maruAssociations -Name 'mailto' -Value 'Maru.Mailto' -Force | Out-Null
New-ItemProperty -LiteralPath $maruRegistered -Name 'Maru' -Value 'Software\Maru\Capabilities' -Force | Out-Null
```

在 Windows「设置 → 应用 → 默认应用」查找 `MAILTO`，选择 Maru。可用 `Start-Process 'mailto:test@example.test?subject=Hello%20Maru&body=Line%201%0D%0ALine%202'` 测试。已有实例会接收该链接并恢复主窗口。普通草稿和链接草稿分别保存，可从「链接草稿」恢复未发送的内容。链接只预填写信字段，发送仍由用户确认。[RFC 6068](https://www.rfc-editor.org/rfc/rfc6068)

## 万封邮件查询基准

```powershell
cargo test --release -p mail-core storage::benchmark::mailbox_10000 -- --ignored --exact --nocapture
```

测试写入临时的 SQLite 文件，使用实际列表、关键词搜索和会话聚合接口查询 80 条首屏记录。输出首轮、21 轮中位数和 p95。关键词搜索测量加密缓存的流式按需解密检索路径。
