# Maru Windows 安装与发布打包说明

本目录包含面向 Windows 11 x64 的 Inno Setup 6 安装脚本，遵循“程序目录与用户数据目录严格分离、升级与普通卸载默认保留全部用户数据”的设计原则。

## 目录结构

- `maru.iss`：Inno Setup 6 安装脚本（支持通过 `/D` 参数覆盖版本号、暂存目录与隔离测试身份）。
- `eula-notice.txt`：安装前向导提示（数据目录分离、测试版未签名说明与第三方许可指引）。
- `languages/ChineseSimplified.isl`：简体中文安装与卸载向导语言包（与官方英文 `Default.isl` 并列提供）。

## 构建工具要求

- [Inno Setup 6](https://jrsoftware.org/isinfo.php)（推荐 6.7.3，当前用户范围安装即可，无需管理员权限）。
- 仓库根目录发布构建脚本：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-windows-release.ps1
```

## 隔离安装、升级与卸载测试

在临时目录与独立测试注册表命名空间下执行全部生命周期测试（不会触碰本机 `%LOCALAPPDATA%\Maru`、真实凭据库或生产注册表项）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-windows-installer.ps1
```
