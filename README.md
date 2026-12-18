<p align="center">
  <img src="design/logo/maru-badge-affinity-overhead-strong.png" width="200" height="200" alt="Maru">
</p>

<h1 align="center">Maru 邮箱</h1>


Maru 是一款轻量的桌面邮件客户端，支持同时管理多个邮箱。

在「全部收件箱」里，你可以同时查看 QQ 邮箱、Gmail 等多个账号的来信。也可以在左侧选择某个账号，单独查看它的收件箱。

## 下载（Windows 11 x64 · 公开测试版 `v0.1.0-beta.1`）

- **[下载 Windows 安装版](https://github.com/remiliaw/Maru/releases/download/v0.1.0-beta.1/Maru-0.1.0-beta.1-Windows-x64-Setup.exe)**（`Maru-0.1.0-beta.1-Windows-x64-Setup.exe`，推荐）
- **[下载 Windows 免安装版](https://github.com/remiliaw/Maru/releases/download/v0.1.0-beta.1/Maru-0.1.0-beta.1-Windows-x64-Portable.zip)**（`Maru-0.1.0-beta.1-Windows-x64-Portable.zip`）
- **[SHA-256 校验文件](https://github.com/remiliaw/Maru/releases/download/v0.1.0-beta.1/SHA256SUMS.txt)** · **[查看当前测试版发布页](https://github.com/remiliaw/Maru/releases/tag/v0.1.0-beta.1)** · **[查看全部发布版本](https://github.com/remiliaw/Maru/releases)**

> **测试版与未签名提示**：`v0.1.0-beta.1` 为首个公开测试版（Pre-release），目前主要在 **Windows 11 x64** 验证（macOS / Linux 暂未提供正式安装包）。当前测试安装包尚未包含 Windows 发布者数字签名，首次运行时 Windows SmartScreen 可能提示“未知发布者”；请先核对官方发布页的 `SHA256SUMS.txt` 一致后再决定运行，切勿为此关闭系统安全防护。

## 安装、卸载与数据位置

- **安装版**：默认安装到当前用户目录 `%LOCALAPPDATA%\Programs\Maru`，无需管理员权限；支持简体中文/英文界面、覆盖升级与标准卸载，并在当前用户范围注册 `mailto` 链接候选项（可在 Windows「设置 → 应用 → 默认应用」中手动选择 Maru，不会强制覆盖您现有的默认邮箱客户端）。
- **免安装版**：解压整个压缩包后直接运行 `mail-app.exe`（请保持同目录 `ultralight\` 文件夹完整），不写入系统注册表或快捷方式。注意：免安装版仍将本地数据与加密密钥分别保存在当前 Windows 用户的 `%LOCALAPPDATA%\Maru` 与「Windows 凭据管理器」中，**不能**仅靠复制程序目录在其他电脑上解密原有邮件或迁移凭据。
- **用户数据目录与普通卸载保护**：邮箱账号、加密后的本地数据库（`mail.sqlite`）、草稿、发件箱队列与设置默认保存在 `%LOCALAPPDATA%\Maru`（可通过 `MARU_DATA_DIR` 环境变量自定义），密码、授权码、OAuth2 令牌与数据库主密钥保存在 Windows 凭据管理器中。**普通卸载只会移除应用程序本身，完整保留上述全部账号、邮件、草稿和设置**，重新安装后可继续使用。
- **文件校验方法（PowerShell）**：
  ```powershell
  Get-FileHash .\Maru-0.1.0-beta.1-Windows-x64-Setup.exe -Algorithm SHA256
  ```
- **从源码运行**：请参阅[构建指南](docs/guide.md)。

## 当前 Beta 版本已知限制

- 当前主要验证 Windows 11 x64；macOS 与 Linux 暂未发布官方二进制包。
- 本地加密备份恢复依赖同一台电脑、同一 Windows 用户及未清除的 Windows 凭据管理器密钥。
- Gmail 等服务商使用 Google OAuth2 时，需按[配置指南](docs/guide.md#google-邮箱-oauth2-登录)自行在 Google Cloud Console 配置桌面应用 Client ID / Secret（或改用应用专用密码）。
- 不同邮箱服务商的 IMAP/SMTP 兼容性仍在持续测试中，遇到问题欢迎前往 [Issues](https://github.com/remiliaw/Maru/issues) 反馈。

## 添加邮箱

点击左侧的「添加邮箱」，输入邮箱地址。Maru 会自动识别常见的邮箱服务商。

### QQ 邮箱

1. 登录网页版 QQ 邮箱，在设置中开启 IMAP/SMTP 服务，生成客户端授权码。
2. 回到 Maru，在「应用密码或授权码」一栏填入刚才生成的授权码。这里不能用 QQ 登录密码。
3. 点击「测试连接」，测试通过后点击「保存账号」。

### Gmail

选择「Google OAuth2」，点击「在浏览器中登录授权」，然后按 Google 页面上的提示完成登录。

如果 Maru 提示缺少 Client ID，请先按 [Google 登录指南](docs/guide.md#google-邮箱-oauth2-登录)完成配置。你也可以选择用 Google 应用专用密码登录。

### 其他邮箱

如果 Maru 没能识别你的邮箱，打开「高级服务器设置」，按邮箱服务商提供的说明填写 IMAP 和 SMTP 服务器地址及端口。填好应用密码或授权码后，测试连接并保存账号。

## 收发邮件

- **查看往来邮件**　切换到「按会话」后，Maru 会把原邮件和回复归在一起。打开其中一封，点击「会话历史」就能查看之前的邮件。
- **搜索邮件**　输入关键词即可搜索邮件主题和发件人。已缓存在本机的邮件还支持正文搜索和离线阅读。
- **保存附件**　点击正文下方的附件名，选择保存位置。Maru 不会覆盖已有的同名文件。
- **保存草稿**　Maru 会自动保存你正在写的邮件。如果添加了附件，发送前请勿移动或删除原文件。
- **后台收信**　勾选「关闭时留在托盘」后，关掉窗口也能继续收信。

| 快捷键 | 操作 |
| --- | --- |
| Ctrl + N | 写邮件 |
| Ctrl + R | 回复当前邮件 |
| Ctrl + F | 跳到搜索框 |
| F5 | 立即同步 |

## 为什么邮件里的图片没有自动显示？

加载远程图片可能会让发件人知道你打开了邮件，因此 Maru 默认不加载这类图片。确认发件人可信后，点击「加载此邮件的图片」。其他邮件的图片仍会被拦截。

如果邮件排版有问题，可以点击「查看原版」，在浏览器中阅读。浏览器预览默认也会拦截远程图片和脚本。你可以分别确认或一次启用两项，也可以随时关闭。图片由 Maru 受限下载，脚本只能限时运行并输出纯文本。外部链接请在「邮件链接」中核对后打开。

预览地址仅供本机短时使用，请勿分享。切换邮件、打开新预览、退出 Maru 或超过 5 分钟后，旧页面无法再向 Maru 请求内容。需要时请重新点击「查看原版」。

---

Maru 使用 Rust 和 Slint 开发，邮件排版由 Ultralight 负责。许可与归属详情见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) 与 [更新日志](CHANGELOG.md)。

<p>
  <a href="https://slint.dev">
    <img src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png" width="120" alt="Made with Slint">
  </a>
</p>

[构建与配置](docs/guide.md) · [安全架构](docs/security.md) · [开发计划](PLAN.md) · [反馈问题](https://github.com/remiliaw/Maru/issues)
