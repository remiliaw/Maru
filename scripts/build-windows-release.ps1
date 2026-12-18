<#
.SYNOPSIS
    构建 Maru Windows x64 发布包（Inno Setup 安装程序、免安装 ZIP 与 SHA256SUMS.txt）。
    兼容 Windows PowerShell 5.1 与 PowerShell 7。
#>
param(
    [string]$UltralightSdk,
    [switch]$SkipSecurityCheck,
    [string]$IsccPath,
    [string]$VersionOverride,
    [string]$OutputRoot = 'dist',
    [switch]$SkipPortableZip,
    [string]$TestAppId,
    [string]$TestRegSubkey,
    [string]$TestMailtoProgId,
    [string]$TestRegisteredAppName,
    [string]$TestAppUserModelId,
    [string]$TestProgramGroup,
    [string]$TestInstallSubdir,
    [string]$TestDisplayName,
    [string]$OutputBaseNameOverride
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    $enc = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, $Content, $enc)
}

function ConvertTo-WindowsNumericVersion {
    param([Parameter(Mandatory)][string]$SemVer)
    if ($SemVer -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.\-]+))?$') {
        throw "版本号格式无效（需要 SemVer 2.0，如 0.1.0-beta.1）：$SemVer"
    }
    $major = [int]$Matches[1]
    $minor = [int]$Matches[2]
    $patch = [int]$Matches[3]
    $pre = $Matches[4]
    if ([string]::IsNullOrWhiteSpace($pre)) {
        return "$major.$minor.$patch.5000"
    }
    $lower = $pre.ToLowerInvariant()
    $build = 500
    if ($lower -match '^alpha(?:\.(\d+))?$') {
        $n = if ($Matches[1]) { [Math]::Min([int]$Matches[1], 999) } else { 0 }
        $build = 1000 + $n
    } elseif ($lower -match '^beta(?:\.(\d+))?$') {
        $n = if ($Matches[1]) { [Math]::Min([int]$Matches[1], 999) } else { 0 }
        $build = 2000 + $n
    } elseif ($lower -match '^rc(?:\.(\d+))?$') {
        $n = if ($Matches[1]) { [Math]::Min([int]$Matches[1], 999) } else { 0 }
        $build = 3000 + $n
    }
    return "$major.$minor.$patch.$build"
}

function Find-InnoSetupCompiler {
    param([string]$ExplicitPath)
    if (![string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (!(Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "指定的 ISCC.exe 不存在：$ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    throw '未找到 Inno Setup 6 编译器 (ISCC.exe)。请先安装 JRSoftware.InnoSetup（当前用户范围即可）。'
}

function Assert-NoReparsePointTree {
    param([Parameter(Mandatory)][string]$RootPath)
    $rootItem = Get-Item -LiteralPath $RootPath -Force
    if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "拒绝包含符号链接或目录联接的目录：$RootPath"
    }
    Get-ChildItem -LiteralPath $RootPath -Recurse -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "打包前检测到意外符号链接或目录联接：$($_.FullName)"
        }
    }
}

function Get-PeInfo {
    param([Parameter(Mandatory)][string]$ExePath)
    $fs = [IO.File]::OpenRead($ExePath)
    try {
        $buf = New-Object byte[] 4096
        $read = $fs.Read($buf, 0, $buf.Length)
    } finally {
        $fs.Dispose()
    }
    if ($read -lt 128 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) {
        throw "无效的 PE 文件头：$ExePath"
    }
    $peOffset = [BitConverter]::ToInt32($buf, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 96) -gt $read) {
        throw "PE 头偏移越界：$ExePath"
    }
    if ($buf[$peOffset] -ne 0x50 -or $buf[$peOffset + 1] -ne 0x45 -or $buf[$peOffset + 2] -ne 0 -or $buf[$peOffset + 3] -ne 0) {
        throw "无效的 PE 签名：$ExePath"
    }
    $subsystem = [BitConverter]::ToUInt16($buf, $peOffset + 24 + 68)
    $ver = [Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
    return [pscustomobject]@{
        Subsystem = $subsystem
        ProductVersion = $ver.ProductVersion
        FileVersion = $ver.FileVersion
    }
}

Push-Location $RepoRoot
try {
    Write-Host '==> [1/8] 读取并校验工作区版本号...'
    $cargoToml = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw -Encoding UTF8
    if ($cargoToml -notmatch '(?ms)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"') {
        throw '无法从根目录 Cargo.toml 解析 [workspace.package].version'
    }
    $workspaceVersion = $Matches[1].Trim()
    $buildVersion = if ([string]::IsNullOrWhiteSpace($VersionOverride)) { $workspaceVersion } else { $VersionOverride.Trim() }
    $numericVersion = ConvertTo-WindowsNumericVersion -SemVer $buildVersion
    Write-Host ("    工作区版本: {0} | 构建版本: {1} | PE 数值版本: {2}" -f $workspaceVersion, $buildVersion, $numericVersion)

    Write-Host '==> [2/8] 检查 Rust 与 Inno Setup 工具链...'
    if (!(Get-Command cargo -ErrorAction SilentlyContinue) -or !(Get-Command rustc -ErrorAction SilentlyContinue)) {
        throw '未检测到 cargo / rustc，请先安装 Rust MSVC 工具链。'
    }
    $iscc = Find-InnoSetupCompiler -ExplicitPath $IsccPath
    Write-Host "    ISCC: $iscc"

    Write-Host '==> [3/8] 检查许可文件与 Ultralight 运行时...'
    foreach ($reqDoc in @('README.md', 'THIRD-PARTY-NOTICES.txt')) {
        if (!(Test-Path -LiteralPath (Join-Path $RepoRoot $reqDoc) -PathType Leaf)) {
            throw "缺少必要发布文档：$reqDoc"
        }
    }
    $ultralightDir = Join-Path $RepoRoot 'target\release\ultralight'
    $ulBuildScript = Join-Path $RepoRoot 'crates\mail-app\ultralight\build.ps1'
    if (![string]::IsNullOrWhiteSpace($UltralightSdk)) {
        & $ulBuildScript -Sdk $UltralightSdk -Output $ultralightDir
        if ($LASTEXITCODE -ne 0) { throw '构建 Ultralight 辅助程序失败' }
    } else {
        if (!(Test-Path -LiteralPath $ultralightDir -PathType Container)) {
            throw "缺少 $ultralightDir。请先使用 -UltralightSdk <路径> 构建 Ultralight 阅读器。"
        }
        & $ulBuildScript -VerifyOnly -Output $ultralightDir
        if ($LASTEXITCODE -ne 0) { throw 'Ultralight SDK 清单校验失败' }
    }
    $helperPath = Join-Path $ultralightDir 'maru-render.exe'
    $helperSha256 = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $helperSize = [string](Get-Item -LiteralPath $helperPath).Length

    if ($SkipSecurityCheck) {
        Write-Host '==> [4/8] 已跳过安全发布检查 (-SkipSecurityCheck)，执行锁定 Release 编译...'
        $oldSha = $env:MARU_RENDER_SHA256
        $oldSize = $env:MARU_RENDER_SIZE
        $oldReq = $env:MARU_REQUIRE_PINNED_HELPER
        try {
            $env:MARU_RENDER_SHA256 = $helperSha256
            $env:MARU_RENDER_SIZE = $helperSize
            $env:MARU_REQUIRE_PINNED_HELPER = '1'
            & cargo build --release --locked -p mail-app
            if ($LASTEXITCODE -ne 0) { throw 'cargo build --release 失败' }
        } finally {
            $env:MARU_RENDER_SHA256 = $oldSha
            $env:MARU_RENDER_SIZE = $oldSize
            $env:MARU_REQUIRE_PINNED_HELPER = $oldReq
        }
    } else {
        Write-Host '==> [4/8] 执行安全发布检查 (scripts/security-release-check.ps1)...'
        $secScript = Join-Path $RepoRoot 'scripts\security-release-check.ps1'
        & $secScript -UltralightDir $ultralightDir
        if ($LASTEXITCODE -ne 0) { throw 'security-release-check.ps1 检查未通过，已停止打包' }
    }

    Write-Host '==> [5/8] 校验 Release 主程序 PE 属性与版本资源...'
    $mainExe = Join-Path $RepoRoot 'target\release\mail-app.exe'
    if (!(Test-Path -LiteralPath $mainExe -PathType Leaf)) {
        throw "未找到 Release 主程序：$mainExe"
    }
    $pe = Get-PeInfo -ExePath $mainExe
    if ($pe.Subsystem -ne 2) {
        throw "mail-app.exe PE Subsystem=$($pe.Subsystem)，预期为 2 (Windows GUI)"
    }
    if ($pe.ProductVersion -ne $workspaceVersion) {
        throw "mail-app.exe ProductVersion=$($pe.ProductVersion) 与 Cargo.toml ($workspaceVersion) 不一致"
    }
    Write-Host ("    mail-app.exe: Subsystem=2, ProductVersion={0}, 固定辅助哈希={1}..." -f $pe.ProductVersion, $helperSha256.Substring(0, 12))

    Write-Host '==> [6/8] 组装白名单 staging 目录并审计敏感文件...'
    $resolvedOutRoot = if ([IO.Path]::IsPathRooted($OutputRoot)) { $OutputRoot } else { Join-Path $RepoRoot $OutputRoot }
    $distDir = Join-Path $resolvedOutRoot ("v{0}" -f $buildVersion)
    $stagingRoot = Join-Path $resolvedOutRoot ("staging\v{0}" -f $buildVersion)
    $appStaging = Join-Path $stagingRoot 'app'
    $portableFolderName = "Maru-{0}-Windows-x64-Portable" -f $buildVersion
    $portableParent = Join-Path $stagingRoot 'portable'
    $portableStaging = Join-Path $portableParent $portableFolderName

    if (Test-Path -LiteralPath $stagingRoot) {
        Remove-Item -LiteralPath $stagingRoot -Recurse -Force
    }
    $null = New-Item -ItemType Directory -Path $appStaging -Force
    $null = New-Item -ItemType Directory -Path $distDir -Force

    $whitelist = @(
        @{ Src = 'target\release\mail-app.exe'; Dst = 'mail-app.exe' },
        @{ Src = 'design\logo\maru.ico'; Dst = 'maru.ico' },
        @{ Src = 'README.md'; Dst = 'README.md' },
        @{ Src = 'THIRD-PARTY-NOTICES.txt'; Dst = 'THIRD-PARTY-NOTICES.txt' },
        @{ Src = 'target\release\ultralight\maru-render.exe'; Dst = 'ultralight\maru-render.exe' },
        @{ Src = 'target\release\ultralight\AppCore.dll'; Dst = 'ultralight\AppCore.dll' },
        @{ Src = 'target\release\ultralight\Ultralight.dll'; Dst = 'ultralight\Ultralight.dll' },
        @{ Src = 'target\release\ultralight\UltralightCore.dll'; Dst = 'ultralight\UltralightCore.dll' },
        @{ Src = 'target\release\ultralight\WebCore.dll'; Dst = 'ultralight\WebCore.dll' },
        @{ Src = 'target\release\ultralight\assets\resources\icudt67l.dat'; Dst = 'ultralight\assets\resources\icudt67l.dat' },
        @{ Src = 'target\release\ultralight\assets\resources\cacert.pem'; Dst = 'ultralight\assets\resources\cacert.pem' },
        @{ Src = 'target\release\ultralight\license\EULA.txt'; Dst = 'ultralight\license\EULA.txt' },
        @{ Src = 'target\release\ultralight\license\LICENSE.txt'; Dst = 'ultralight\license\LICENSE.txt' },
        @{ Src = 'target\release\ultralight\license\NOTICES.md'; Dst = 'ultralight\license\NOTICES.md' }
    )

    foreach ($entry in $whitelist) {
        $srcFull = Join-Path $RepoRoot $entry.Src
        if (!(Test-Path -LiteralPath $srcFull -PathType Leaf)) {
            throw "缺少白名单运行文件：$($entry.Src)"
        }
        $srcItem = Get-Item -LiteralPath $srcFull -Force
        if ($srcItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "拒绝打包符号链接文件：$srcFull"
        }
        $dstFull = Join-Path $appStaging $entry.Dst
        $dstDir = Split-Path -Path $dstFull -Parent
        if (!(Test-Path -LiteralPath $dstDir)) {
            $null = New-Item -ItemType Directory -Path $dstDir -Force
        }
        Copy-Item -LiteralPath $srcFull -Destination $dstFull -Force
    }

    Assert-NoReparsePointTree -RootPath $appStaging
    $expectedRelSet = @($whitelist | ForEach-Object { $_.Dst.ToLowerInvariant() } | Sort-Object)
    $actualRelSet = @(Get-ChildItem -LiteralPath $appStaging -Recurse -File | ForEach-Object {
        $_.FullName.Substring($appStaging.Length + 1).ToLowerInvariant()
    } | Sort-Object)
    if (($expectedRelSet -join '|') -ne ($actualRelSet -join '|')) {
        throw "安装 staging 目录文件集合与白名单不一致！"
    }
    & $ulBuildScript -VerifyOnly -Output (Join-Path $appStaging 'ultralight') -ExpectedHelperSha256 $helperSha256
    if ($LASTEXITCODE -ne 0) { throw '安装 staging Ultralight 完整性校验失败' }

    Write-Host '==> [7/8] 构建 Inno Setup 安装包与免安装便携版 ZIP...'
    $issPath = Join-Path $RepoRoot 'installer\windows\maru.iss'
    $setupBaseName = if ([string]::IsNullOrWhiteSpace($OutputBaseNameOverride)) {
        "Maru-{0}-Windows-x64-Setup" -f $buildVersion
    } else {
        $OutputBaseNameOverride.Trim()
    }
    $setupExe = Join-Path $distDir ("{0}.exe" -f $setupBaseName)
    if (Test-Path -LiteralPath $setupExe) {
        Remove-Item -LiteralPath $setupExe -Force
    }

    $isccArgs = @(
        "/DAppVersion=$buildVersion",
        "/DNumericVersion=$numericVersion",
        "/DStagingDir=$appStaging",
        "/DOutputDir=$distDir",
        "/DOutputBaseName=$setupBaseName"
    )
    if (![string]::IsNullOrWhiteSpace($TestAppId)) { $isccArgs += "/DAppIdValue=$TestAppId" }
    if (![string]::IsNullOrWhiteSpace($TestRegSubkey)) { $isccArgs += "/DRegSubkey=$TestRegSubkey" }
    if (![string]::IsNullOrWhiteSpace($TestMailtoProgId)) { $isccArgs += "/DMailtoProgId=$TestMailtoProgId" }
    if (![string]::IsNullOrWhiteSpace($TestRegisteredAppName)) { $isccArgs += "/DRegisteredAppName=$TestRegisteredAppName" }
    if (![string]::IsNullOrWhiteSpace($TestAppUserModelId)) { $isccArgs += "/DAppUserModelId=$TestAppUserModelId" }
    if (![string]::IsNullOrWhiteSpace($TestProgramGroup)) { $isccArgs += "/DProgramGroupName=$TestProgramGroup" }
    if (![string]::IsNullOrWhiteSpace($TestInstallSubdir)) { $isccArgs += "/DDefaultInstallSubdir=$TestInstallSubdir" }
    if (![string]::IsNullOrWhiteSpace($TestDisplayName)) { $isccArgs += "/DDisplayAppName=$TestDisplayName" }
    $isccArgs += $issPath

    & $iscc @isccArgs
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $setupExe -PathType Leaf)) {
        throw "Inno Setup 编译失败，退出码 $LASTEXITCODE"
    }

    $producedFiles = New-Object 'System.Collections.Generic.List[string]'
    $producedFiles.Add($setupExe)

    if (!$SkipPortableZip) {
        $null = New-Item -ItemType Directory -Path $portableStaging -Force
        Copy-Item -Path (Join-Path $appStaging '*') -Destination $portableStaging -Recurse -Force
        $portableNotice = @"
Maru 邮箱 $buildVersion（Windows x64 免安装版）
============================================

1. 使用方法
   - 解压整个压缩包后，直接运行目录中的 mail-app.exe 即可。
   - 请保持同目录下的 ultralight\ 文件夹及其中全部文件完整；缺失或被修改时，
     应用会按安全策略回退为纯文本阅读。

2. 免安装版与系统集成边界
   - 免安装版不会自动修改 Windows 注册表、不会自动注册 mailto 协议，
     也不会自动创建开始菜单或桌面快捷方式。
   - 如有需要将此版本加入「默认应用」候选项，请参阅 README.md / docs/guide.md。

3. 用户数据与系统凭据归属说明（重要）
   - 本地邮箱缓存与配置默认保存在当前 Windows 用户的：
     %LOCALAPPDATA%\Maru
     （也可在启动前设置 MARU_DATA_DIR 环境变量指定自定义目录）。
   - 邮箱密码、OAuth2 令牌与加密数据库主密钥由当前 Windows 用户的
     「Windows 凭据管理器」托管，保存在系统安全存储区而非本程序目录。
   - 因此本免安装版指“无需运行安装程序即可使用”；直接把程序目录复制到其他电脑
     或重装系统后，无法仅凭程序目录解密原电脑的数据或迁移系统凭据。

4. 校验与反馈
   - 请核对发布页提供的 SHA256SUMS.txt 校验文件。
   - 完整许可说明见 THIRD-PARTY-NOTICES.txt 与 ultralight\license\。
   - 问题反馈：https://github.com/remiliaw/Maru/issues
"@
        Write-Utf8NoBomFile -Path (Join-Path $portableStaging 'PORTABLE-README.txt') -Content $portableNotice
        Assert-NoReparsePointTree -RootPath $portableStaging
        & $ulBuildScript -VerifyOnly -Output (Join-Path $portableStaging 'ultralight') -ExpectedHelperSha256 $helperSha256
        if ($LASTEXITCODE -ne 0) { throw '便携版 staging Ultralight 完整性校验失败' }

        $zipPath = Join-Path $distDir ("Maru-{0}-Windows-x64-Portable.zip" -f $buildVersion)
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory(
            $portableParent,
            $zipPath,
            [IO.Compression.CompressionLevel]::Optimal,
            $false
        )
        $producedFiles.Add($zipPath)
    }

    Write-Host '==> [8/8] 计算 SHA-256 并生成 SHA256SUMS.txt...'
    $sumLines = New-Object 'System.Collections.Generic.List[string]'
    $summaryRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($artifact in $producedFiles) {
        $item = Get-Item -LiteralPath $artifact
        $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        $sigStatus = if ($item.Extension -eq '.exe') {
            $sig = Get-AuthenticodeSignature -FilePath $artifact -ErrorAction SilentlyContinue
            if ($sig) { $sig.Status.ToString() } else { 'NotSigned' }
        } else {
            'N/A (ZIP)'
        }
        $sumLines.Add(("{0}  {1}" -f $hash, $item.Name))
        $summaryRows.Add([pscustomobject]@{
            File         = $item.Name
            Bytes        = $item.Length
            MiB          = [Math]::Round($item.Length / 1MB, 2)
            Authenticode = $sigStatus
            SHA256       = $hash
        })
    }
    $sumsPath = Join-Path $distDir 'SHA256SUMS.txt'
    Write-Utf8NoBomFile -Path $sumsPath -Content (($sumLines -join "`n") + "`n")

    Write-Host ''
    Write-Host '================ Windows 发布构建结果 ================'
    $summaryRows | Format-Table -AutoSize | Out-String | Write-Host
    Write-Host ("校验文件: {0}" -f $sumsPath)
} finally {
    Pop-Location
}
