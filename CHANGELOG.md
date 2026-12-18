# 更新日志 (Changelog)

## v0.1.0-beta.1 (2026-12-18)

Windows 11 x64 首个公开测试版（GitHub Pre-release）。

### 安装与分发

- 新增基于 **Inno Setup 6** 的 Windows x64 当前用户安装程序（默认路径 `%LOCALAPPDATA%\Programs\Maru`），无需管理员权限，支持简体中文与英文安装界面。
- 安装目录与用户数据目录（`%LOCALAPPDATA%\Maru` 或自定义 `MARU_DATA_DIR`）严格分离，安装程序自动阻止选择与数据目录重叠的路径。
- 支持同版本修复、旧测试版覆盖升级与 SemVer 降级阻止（Beta < RC < 稳定版），升级及卸载前通过 Windows Restart Manager 请求托盘/运行实例优雅退出，不强杀进程、不覆盖邮箱数据与系统凭据。
- 普通卸载移除安装程序拥有之程序文件、快捷方式及归属当前安装实例的注册表项，默认完整保留所有账号、加密本地邮件、草稿、发件箱队列、用户设置及目录内用户自建文件。
- 安装版在 `HKCU` 注册 `mailto` 协议候选项与 `Maru.Mail.Desktop` 通知应用标识，可供用户在 Windows「默认应用」中选择，绝不强制覆盖既有默认客户端。
- 同步提供免安装便携版 ZIP（`Maru-0.1.0-beta.1-Windows-x64-Portable.zip`）及 `SHA256SUMS.txt`；免安装版不修改系统注册表，并附带清晰的数据与凭据归属说明。
- 新增 `scripts/build-windows-release.ps1`、`scripts/test-windows-installer.ps1`、`scripts/publish-github-release.ps1` 及 `THIRD-PARTY-NOTICES.txt`。

### 核心功能与安全基线（S1–S8.1）

- 多账号（QQ 邮箱、Gmail OAuth2 PKCE、自定义 IMAP/SMTP）收发、会话归集、全文/离线搜索、草稿自动保存、待发送发件箱与系统托盘。
- 本地 SQLite 数据（正文、HTML、头信息、草稿、发件箱、账号配置）全量应用层 AES-256-GCM 透明加密，独立数据库随机身份（`db-v2:`）与系统凭据库密钥托管。
- 分层 HTML 安全阅读：独立零能力 AppContainer + Job Object 沙箱 `maru-render.exe`（编译期固化 SHA-256）、远程图片默认占位与单次确认、本地短期隔离浏览器原版预览。
- 离线 Mozilla Public Suffix List（`psl` 2.1.280）发件域名认证对齐与反钓鱼链接比对、附件风险分级及 Windows NTFS MOTW / `IAttachmentExecute` 集成。
