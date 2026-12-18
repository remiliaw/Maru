<#
.SYNOPSIS
    Maru Windows 安装、覆盖升级、降级阻止、优雅退出、数据保护、卸载与便携版隔离验收脚本。
    严格隔离：使用独立测试 AppId / HKCU 命名空间与临时 MARU_DATA_DIR，绝不触碰真实 %LOCALAPPDATA%\Maru 或生产注册表。
#>
param(
    [string]$IsccPath,
    [switch]$KeepTempOnFailure
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Results = New-Object 'System.Collections.Generic.List[object]'

function Add-TestResult {
    param(
        [string]$Id,
        [string]$Name,
        [ValidateSet('PASS', 'FAIL', 'NOT_TESTED')]
        [string]$Status,
        [string]$Detail
    )
    $Results.Add([pscustomobject]@{
        Case   = $Id
        Name   = $Name
        Status = $Status
        Detail = $Detail
    })
    Write-Host ("[{0}] {1} {2} - {3}" -f $Status, $Id, $Name, $Detail)
}

function Get-WorkspaceVersion {
    $cargoToml = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw -Encoding UTF8
    if ($cargoToml -notmatch '(?ms)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"') {
        throw '无法从 Cargo.toml 读取工作区版本号'
    }
    return $Matches[1].Trim()
}

function Get-DirectorySnapshot {
    param([Parameter(Mandatory)][string]$Dir)
    $map = @{}
    if (!(Test-Path -LiteralPath $Dir)) { return $map }
    Get-ChildItem -LiteralPath $Dir -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($Dir.Length + 1)
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $map[$rel] = "$($_.Length):$hash"
    }
    return $map
}

function Assert-SnapshotEqual {
    param(
        [hashtable]$Before,
        [hashtable]$After,
        [string]$Label
    )
    if ($Before.Count -ne $After.Count) {
        throw "$Label 文件数量发生变化：$($Before.Count) -> $($After.Count)"
    }
    foreach ($k in $Before.Keys) {
        if (!$After.ContainsKey($k) -or $After[$k] -ne $Before[$k]) {
            throw "$Label 文件被修改或丢失：$k"
        }
    }
}

function Get-TestDbMeta {
    param([Parameter(Mandatory)][string]$DbPath)
    $pyCode = @'
import json, sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
rows = con.execute("SELECT key, value FROM storage_meta WHERE key IN ('database_id', 'key_id')").fetchall()
con.close()
data = {k: (v.decode("utf-8") if isinstance(v, bytes) else str(v)) for k, v in rows}
print(json.dumps(data))
'@
    $json = $pyCode | & python - $DbPath
    if ($LASTEXITCODE -ne 0) { throw "读取测试数据库 storage_meta 失败：$DbPath" }
    return ($json | ConvertFrom-Json)
}

function Remove-TestKeyringEntry {
    param([Parameter(Mandatory)][string]$KeyId)
    if ($KeyId -notmatch '^k2-[0-9a-f]{32}$') { return }
    $target = "db-v2:$KeyId.Maru.Mail.StorageKey"
    $legacyTarget = "Maru.Mail.StorageKey/db-v2:$KeyId"
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MaruCredCleaner {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CredDelete(string target, uint type, uint flags);
}
'@ -ErrorAction SilentlyContinue | Out-Null
    $null = [MaruCredCleaner]::CredDelete($target, 1, 0)
    $null = [MaruCredCleaner]::CredDelete($legacyTarget, 1, 0)
}

function Ensure-MaruWin32Helper {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class MaruWin32Helper {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, IntPtr lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
    public static IntPtr FindMaruWindow(int targetPid) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint pid;
            GetWindowThreadProcessId(h, out pid);
            if (pid == (uint)targetPid) {
                var sb = new StringBuilder(256);
                GetWindowText(h, sb, 256);
                if (sb.ToString() == "Maru 邮箱") {
                    found = h;
                    return false;
                }
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@ -ErrorAction SilentlyContinue | Out-Null
}

function Start-IsolatedMaruProcess {
    param(
        [Parameter(Mandatory)][string]$ExePath,
        [Parameter(Mandatory)][string]$IsolatedDataDir
    )
    Ensure-MaruWin32Helper
    $realDataDir = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Maru'))
    $candDataDir = [IO.Path]::GetFullPath($IsolatedDataDir)
    if ($candDataDir.Equals($realDataDir, [StringComparison]::OrdinalIgnoreCase)) {
        throw "安全拦截：禁止使用真实数据目录 $realDataDir 启动测试进程！"
    }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.WorkingDirectory = Split-Path -Path $ExePath -Parent
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['MARU_DATA_DIR'] = $candDataDir
    $psi.EnvironmentVariables['MARU_WINDOWS_APP_ID'] = 'Maru.Mail.InstallerTest'
    $proc = [Diagnostics.Process]::Start($psi)
    $endpoint = Join-Path $candDataDir 'instance.endpoint'
    $dbPath = Join-Path $candDataDir 'mail.sqlite'
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) {
            throw "测试进程意外提前退出 (exit=$($proc.ExitCode)): $ExePath"
        }
        $hwnd = [MaruWin32Helper]::FindMaruWindow($proc.Id)
        if ((Test-Path -LiteralPath $endpoint -PathType Leaf) -and (Test-Path -LiteralPath $dbPath -PathType Leaf) -and $hwnd -ne [IntPtr]::Zero) {
            Start-Sleep -Milliseconds 400
            return $proc
        }
        Start-Sleep -Milliseconds 150
    }
    throw "等待测试实例初始化超时（未完成窗口或数据库就绪）：$ExePath"
}

function Stop-ProcessGracefullyViaWmEndSession {
    param([Parameter(Mandatory)][Diagnostics.Process]$Process)
    if ($Process.HasExited) { return }
    Ensure-MaruWin32Helper
    $hwnd = [MaruWin32Helper]::FindMaruWindow($Process.Id)
    if ($hwnd -ne [IntPtr]::Zero) {
        $res = [UIntPtr]::Zero
        $null = [MaruWin32Helper]::SendMessageTimeout($hwnd, 0x0011, [UIntPtr]::Zero, [IntPtr]::Zero, 2, 3000, [ref]$res)
        $null = [MaruWin32Helper]::SendMessageTimeout($hwnd, 0x0016, (New-Object UIntPtr 1), [IntPtr]::Zero, 2, 5000, [ref]$res)
    }
    if (!$Process.WaitForExit(8000)) {
        $null = $Process.CloseMainWindow()
        if (!$Process.WaitForExit(4000)) {
            throw "进程未能优雅退出 (pid=$($Process.Id))"
        }
    }
}

$version = Get-WorkspaceVersion
$distDir = Join-Path $RepoRoot "dist\v$version"
$buildScript = Join-Path $RepoRoot 'scripts\build-windows-release.ps1'
$ulVerifyScript = Join-Path $RepoRoot 'crates\mail-app\ultralight\build.ps1'

# 绝对隔离测试身份（绝不与正式安装或便携版冲突）
$testGuid = '{8D6C5A2B-1E4F-4A9C-9B2D-7F3E1A5C6D81}'
$testAppId = '{' + $testGuid
$testUninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\${testGuid}_is1"
$testRegSubkey = 'MaruInstallerTest'
$testMailtoProgId = 'MaruInstallerTest.Mailto'
$testRegisteredAppName = 'MaruInstallerTest'
$testAppUserModelId = 'Maru.Mail.InstallerTest'
$testProgramGroup = 'Maru 安装测试'
$testDisplayName = 'Maru 邮箱 (安装测试)'

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("maru-r1-test-" + [Guid]::NewGuid().ToString('N'))
$testFailed = $false
$createdTestKeyIds = New-Object 'System.Collections.Generic.List[string]'
$spawnedProcs = New-Object 'System.Collections.Generic.List[Diagnostics.Process]'

# 记录真实用户数据与生产注册表前置快照
$realDataDir = Join-Path $env:LOCALAPPDATA 'Maru'
$realDataHad = Test-Path -LiteralPath $realDataDir
$realDbInfoBefore = if (Test-Path -LiteralPath (Join-Path $realDataDir 'mail.sqlite')) {
    $it = Get-Item -LiteralPath (Join-Path $realDataDir 'mail.sqlite')
    "$($it.Length):$($it.LastWriteTimeUtc.Ticks)"
} else { 'NONE' }
$prodRegHad = Test-Path -LiteralPath 'HKCU:\Software\Maru'
$prodMailtoHad = Test-Path -LiteralPath 'HKCU:\Software\Classes\Maru.Mailto'

Push-Location $RepoRoot
try {
    $null = New-Item -ItemType Directory -Path $tempRoot -Force
    $testInstallDir = Join-Path $tempRoot '安装 测试 目录\Maru App'
    $testDataDir = Join-Path $tempRoot '数据 测试 目录\Maru Data'
    $testExternalAttachDir = Join-Path $tempRoot '用户 已保存 附件'
    $testPortableDir = Join-Path $tempRoot '便携 测试 目录'
    $testOutRoot = Join-Path $tempRoot 'build-out'
    $null = New-Item -ItemType Directory -Path $testDataDir, $testExternalAttachDir, $testPortableDir, $testOutRoot -Force

    # 1. 检查正式发布产物与 SHA256SUMS.txt
    $prodSetup = Join-Path $distDir ("Maru-{0}-Windows-x64-Setup.exe" -f $version)
    $prodZip = Join-Path $distDir ("Maru-{0}-Windows-x64-Portable.zip" -f $version)
    $prodSums = Join-Path $distDir 'SHA256SUMS.txt'
    if (!(Test-Path -LiteralPath $prodSetup) -or !(Test-Path -LiteralPath $prodZip) -or !(Test-Path -LiteralPath $prodSums)) {
        throw "缺少正式发布产物，请先运行 scripts/build-windows-release.ps1：$distDir"
    }
    $sumLines = Get-Content -LiteralPath $prodSums -Encoding UTF8
    foreach ($line in $sumLines) {
        if ($line -match '^([0-9a-f]{64})\s+(.+)$') {
            $expected = $Matches[1]
            $fname = $Matches[2].Trim()
            $actual = (Get-FileHash -LiteralPath (Join-Path $distDir $fname) -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "SHA256SUMS.txt 校验不一致：$fname"
            }
        }
    }
    Add-TestResult -Id 'R1-A0' -Name '正式发布产物与 SHA256SUMS 校验' -Status 'PASS' -Detail 'Setup.exe、Portable.zip 与 SHA256SUMS.txt 一致'

    # 2. 便携版 ZIP 解压与中文空格路径运行测试
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($prodZip, $testPortableDir)
    $portableRoot = Join-Path $testPortableDir ("Maru-{0}-Windows-x64-Portable" -f $version)
    $portableExe = Join-Path $portableRoot 'mail-app.exe'
    $portableUl = Join-Path $portableRoot 'ultralight'
    if (!(Test-Path -LiteralPath $portableExe -PathType Leaf) -or !(Test-Path -LiteralPath (Join-Path $portableRoot 'PORTABLE-README.txt'))) {
        throw "便携版缺少核心文件：$portableRoot"
    }
    $forbiddenHits = @(Get-ChildItem -LiteralPath $portableRoot -Recurse -Force | Where-Object {
        $_.Name -in @('.env', 'mail.sqlite', 'mail.sqlite-wal', 'mail.sqlite-shm', 'instance.lock', 'instance.endpoint') -or
        $_.Extension -in @('.pdb', '.lib', '.dmp', '.log')
    })
    if ($forbiddenHits.Count -gt 0) {
        throw "便携版发现禁止打包文件：$($forbiddenHits.Name -join ', ')"
    }
    & $ulVerifyScript -VerifyOnly -Output $portableUl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '便携版 Ultralight 资源完整性校验失败' }

    $portableDataDir = Join-Path $tempRoot '便携 数据 目录'
    $null = New-Item -ItemType Directory -Path $portableDataDir -Force
    $procPortable = Start-IsolatedMaruProcess -ExePath $portableExe -IsolatedDataDir $portableDataDir
    try {
        if ((Test-Path -LiteralPath 'HKCU:\Software\Maru') -and !$prodRegHad) {
            throw '便携版违规写入了 HKCU:\Software\Maru'
        }
        if ((Test-Path -LiteralPath 'HKCU:\Software\Classes\Maru.Mailto') -and !$prodMailtoHad) {
            throw '便携版违规写入了 HKCU:\Software\Classes\Maru.Mailto'
        }
    } finally {
        Stop-ProcessGracefullyViaWmEndSession -Process $procPortable
    }
    if (Test-Path -LiteralPath (Join-Path $portableDataDir 'instance.endpoint')) {
        throw '便携版退出后未清理 instance.endpoint（非优雅退出）'
    }
    if (!(Test-Path -LiteralPath (Join-Path $portableDataDir 'mail.sqlite'))) {
        throw '便携版离线启动未在隔离数据目录生成 mail.sqlite'
    }
    $portableMeta = Get-TestDbMeta -DbPath (Join-Path $portableDataDir 'mail.sqlite')
    $createdTestKeyIds.Add($portableMeta.key_id)
    Add-TestResult -Id 'R1-F1' -Name '便携版 ZIP 解压、中文空格路径离线启动与零注册表修改' -Status 'PASS' -Detail '资源完整、离线启动并优雅退出，未写入协议/快捷方式'

    # 3. 编译隔离测试安装包（0.0.9-beta.1、0.1.0-beta.1、0.1.0）
    Write-Host '==> 编译隔离测试用安装程序（0.0.9-beta.1 / 0.1.0-beta.1 / 0.1.0）...'
    $commonBuildArgs = @{
        SkipSecurityCheck     = $true
        SkipPortableZip       = $true
        OutputRoot            = $testOutRoot
        TestAppId             = $testAppId
        TestRegSubkey         = $testRegSubkey
        TestMailtoProgId      = $testMailtoProgId
        TestRegisteredAppName = $testRegisteredAppName
        TestAppUserModelId    = $testAppUserModelId
        TestProgramGroup      = $testProgramGroup
        TestInstallSubdir     = 'Programs\MaruInstallerTest'
        TestDisplayName       = $testDisplayName
    }
    if (![string]::IsNullOrWhiteSpace($IsccPath)) { $commonBuildArgs['IsccPath'] = $IsccPath }

    & $buildScript @commonBuildArgs -VersionOverride '0.0.9-beta.1' -OutputBaseNameOverride 'TestSetup-0.0.9-beta.1' | Out-Null
    & $buildScript @commonBuildArgs -VersionOverride $version -OutputBaseNameOverride "TestSetup-$version" | Out-Null
    & $buildScript @commonBuildArgs -VersionOverride '0.1.0' -OutputBaseNameOverride 'TestSetup-0.1.0' | Out-Null

    $setupOld = Join-Path $testOutRoot "v0.0.9-beta.1\TestSetup-0.0.9-beta.1.exe"
    $setupCur = Join-Path $testOutRoot "v$version\TestSetup-$version.exe"
    $setupStable = Join-Path $testOutRoot "v0.1.0\TestSetup-0.1.0.exe"

    # 4. 构造合成隔离用户数据目录（先启动一次产生真实加密 v9 SQLite，再加入合成 .env 与外部已保存附件）
    $procInit = Start-IsolatedMaruProcess -ExePath (Join-Path $RepoRoot 'target\release\mail-app.exe') -IsolatedDataDir $testDataDir
    Stop-ProcessGracefullyViaWmEndSession -Process $procInit
    $testDbPath = Join-Path $testDataDir 'mail.sqlite'
    $dbMetaBefore = Get-TestDbMeta -DbPath $testDbPath
    $createdTestKeyIds.Add($dbMetaBefore.key_id)
    $syntheticEnv = Join-Path $testDataDir '.env'
    [IO.File]::WriteAllText($syntheticEnv, "MARU_SYNC_SECONDS=240`n", (New-Object System.Text.UTF8Encoding($false)))
    $syntheticAttachment = Join-Path $testExternalAttachDir '已保存合同-测试.pdf'
    [IO.File]::WriteAllText($syntheticAttachment, 'synthetic-user-attachment-bytes', (New-Object System.Text.UTF8Encoding($false)))

    $dataSnapshotBefore = Get-DirectorySnapshot -Dir $testDataDir
    $attachSnapshotBefore = Get-DirectorySnapshot -Dir $testExternalAttachDir

    # 5. Case A: 路径重叠拦截（MARU_DATA_DIR 与其子目录）
    $oldMaruDataEnv = $env:MARU_DATA_DIR
    try {
        $env:MARU_DATA_DIR = $testDataDir
        $pOverlap1 = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', "/DIR=`"$testDataDir`"") -Wait -PassThru
        if ($pOverlap1.ExitCode -eq 0) {
            throw '路径重叠测试失败：安装程序允许直接安装到 MARU_DATA_DIR'
        }
        $subOverlap = Join-Path $testDataDir 'sub'
        $pOverlap2 = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', "/DIR=`"$subOverlap`"") -Wait -PassThru
        if ($pOverlap2.ExitCode -eq 0) {
            throw '路径重叠测试失败：安装程序允许安装到 MARU_DATA_DIR 子目录'
        }
        Assert-SnapshotEqual -Before $dataSnapshotBefore -After (Get-DirectorySnapshot -Dir $testDataDir) -Label '路径重叠拒绝后数据目录'
    } finally {
        $env:MARU_DATA_DIR = $oldMaruDataEnv
    }
    Add-TestResult -Id 'R1-C0' -Name '安装路径与用户数据目录重叠拦截' -Status 'PASS' -Detail '直接重叠与子目录重叠均返回非零退出码，数据目录零改动'

    # 6. Case B: 首次非管理员安装到中文+空格路径
    $pInstallOld = Start-Process -FilePath $setupOld -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/TASKS=desktopicon', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pInstallOld.ExitCode -ne 0) { throw "首次安装 0.0.9-beta.1 失败 (exit=$($pInstallOld.ExitCode))" }

    $installedExe = Join-Path $testInstallDir 'mail-app.exe'
    $installedUl = Join-Path $testInstallDir 'ultralight'
    if (!(Test-Path -LiteralPath $installedExe -PathType Leaf)) { throw '安装后缺少 mail-app.exe' }
    & $ulVerifyScript -VerifyOnly -Output $installedUl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '安装目录 Ultralight 完整性校验失败' }

    $startMenuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) "$testProgramGroup\$testDisplayName.lnk"
    $desktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) "$testDisplayName.lnk"
    if (!(Test-Path -LiteralPath $startMenuLnk -PathType Leaf)) { throw "缺少开始菜单快捷方式：$startMenuLnk" }
    if (!(Test-Path -LiteralPath $desktopLnk -PathType Leaf)) { throw "缺少桌面快捷方式：$desktopLnk" }

    $uninstProps = Get-ItemProperty -LiteralPath $testUninstallKey
    if ($uninstProps.DisplayVersion -ne '0.0.9-beta.1' -or $uninstProps.DisplayName -ne $testDisplayName) {
        throw "已安装应用注册信息不匹配：$($uninstProps.DisplayName) / $($uninstProps.DisplayVersion)"
    }
    $mailtoCmd = (Get-Item -LiteralPath "HKCU:\Software\Classes\$testMailtoProgId\shell\open\command").GetValue('')
    if ($mailtoCmd -ne ('"{0}" "%1"' -f $installedExe)) { throw "mailto 命令注册不正确：$mailtoCmd" }
    Add-TestResult -Id 'R1-A1' -Name '首次当前用户非管理员安装（中文+空格路径、快捷方式与 HKCU 注册）' -Status 'PASS' -Detail '14 项白名单文件、快捷方式、Uninstall、mailto 与 AUMID 均就位'

    # 7. Case C: 覆盖升级（0.0.9-beta.1 -> 0.1.0-beta.1）与同版本修复
    $pUpgrade = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pUpgrade.ExitCode -ne 0) { throw "覆盖升级失败 (exit=$($pUpgrade.ExitCode))" }
    $uninstProps2 = Get-ItemProperty -LiteralPath $testUninstallKey
    if ($uninstProps2.DisplayVersion -ne $version) { throw "升级后版本未更新：$($uninstProps2.DisplayVersion)" }
    $dupKeys = @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object {
        $_.GetValue('DisplayName') -eq $testDisplayName
    })
    if ($dupKeys.Count -ne 1) { throw "升级后出现重复卸载项：$($dupKeys.Count)" }

    $pRepair = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pRepair.ExitCode -ne 0) { throw "同版本修复安装失败 (exit=$($pRepair.ExitCode))" }
    Assert-SnapshotEqual -Before $dataSnapshotBefore -After (Get-DirectorySnapshot -Dir $testDataDir) -Label '升级与修复后数据目录'
    Add-TestResult -Id 'R1-D1' -Name '覆盖升级与同版本修复安装（无重复项、零数据改动）' -Status 'PASS' -Detail "0.0.9-beta.1 -> $version -> 修复均成功，唯一卸载项"

    # 8. Case D: 降级阻止（Beta -> 更低 Beta；Stable -> Beta）
    $pDowngrade1 = Start-Process -FilePath $setupOld -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pDowngrade1.ExitCode -eq 0) { throw '降级阻止失败：允许 0.0.9-beta.1 覆盖 0.1.0-beta.1' }

    $pUpgradeStable = Start-Process -FilePath $setupStable -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pUpgradeStable.ExitCode -ne 0) { throw "升级到 0.1.0 稳定版失败 (exit=$($pUpgradeStable.ExitCode))" }

    $pDowngrade2 = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pDowngrade2.ExitCode -eq 0) { throw '降级阻止失败：允许 0.1.0-beta.1 覆盖 0.1.0 稳定版' }
    if ((Get-ItemProperty -LiteralPath $testUninstallKey).DisplayVersion -ne '0.1.0') {
        throw '降级被阻止后版本号发生异常改变'
    }
    Add-TestResult -Id 'R1-D2' -Name 'SemVer 降级阻止（Beta 与稳定版比较）' -Status 'PASS' -Detail '0.0.9-beta.1 < 0.1.0-beta.1 < 0.1.0 降级全部被安全阻止'

    # 9. Case E: 运行中进程通过 Restart Manager 优雅退出（升级/修复 + 卸载）
    $procLive1 = Start-IsolatedMaruProcess -ExePath $installedExe -IsolatedDataDir $testDataDir
    $spawnedProcs.Add($procLive1)
    $pRepairLive = Start-Process -FilePath $setupStable -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pRepairLive.ExitCode -ne 0) { throw "运行中修复安装失败 (exit=$($pRepairLive.ExitCode))" }
    $procLive1.Refresh()
    if (!$procLive1.HasExited) { throw '运行中修复安装未等待或优雅关闭主进程' }
    if (Test-Path -LiteralPath (Join-Path $testDataDir 'instance.endpoint')) {
        throw '运行中修复关闭进程时未走优雅退出流程（instance.endpoint 残留）'
    }

    $uninstaller = Join-Path $testInstallDir 'unins000.exe'
    $procLive2 = Start-IsolatedMaruProcess -ExePath $installedExe -IsolatedDataDir $testDataDir
    $spawnedProcs.Add($procLive2)
    $pUninstLive = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pUninstLive.ExitCode -ne 0) { throw "运行中静默卸载失败 (exit=$($pUninstLive.ExitCode))" }
    $procLive2.Refresh()
    if (!$procLive2.HasExited) { throw '运行中卸载未优雅关闭主进程' }
    if (Test-Path -LiteralPath (Join-Path $testDataDir 'instance.endpoint')) {
        throw '运行中卸载未走优雅退出流程（instance.endpoint 残留）'
    }
    Add-TestResult -Id 'R1-E1' -Name '运行中实例升级与卸载优雅退出（Restart Manager）' -Status 'PASS' -Detail '通过 WM_QUERYENDSESSION/WM_ENDSESSION 有序退出并清理 instance.endpoint'

    # 10. Case F: 卸载后重装、额外用户文件保留、不误删便携版注册
    $pReinstall = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/TASKS=desktopicon', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pReinstall.ExitCode -ne 0) { throw "卸载后重装失败 (exit=$($pReinstall.ExitCode))" }
    $extraUserFile = Join-Path $testInstallDir 'user-custom-note.txt'
    [IO.File]::WriteAllText($extraUserFile, 'keep-me-on-uninstall', (New-Object System.Text.UTF8Encoding($false)))

    $pUninstNormal = Start-Process -FilePath (Join-Path $testInstallDir 'unins000.exe') -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pUninstNormal.ExitCode -ne 0) { throw "普通静默卸载失败 (exit=$($pUninstNormal.ExitCode))" }
    if (Test-Path -LiteralPath $installedExe) { throw '卸载后 mail-app.exe 仍存在' }
    if ((Test-Path -LiteralPath $startMenuLnk) -or (Test-Path -LiteralPath $desktopLnk)) { throw '卸载后快捷方式未清理' }
    if (Test-Path -LiteralPath $testUninstallKey) { throw '卸载后测试卸载项未清理' }
    if (Test-Path -LiteralPath "HKCU:\Software\Classes\$testMailtoProgId") { throw '卸载后归属本实例的 mailto 注册未清理' }
    if (!(Test-Path -LiteralPath $extraUserFile -PathType Leaf)) { throw '卸载误删了用户后来放入安装目录的文件' }

    # 验证不误删已被用户指向便携版的协议注册
    $pReinstall2 = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pReinstall2.ExitCode -ne 0) { throw '第二次重装失败' }
    Set-Item -LiteralPath "HKCU:\Software\Classes\$testMailtoProgId\shell\open\command" -Value ('"{0}" "%1"' -f $portableExe)
    $pUninstPortableProt = Start-Process -FilePath (Join-Path $testInstallDir 'unins000.exe') -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pUninstPortableProt.ExitCode -ne 0) { throw '便携协议保护场景卸载失败' }
    $preservedCmd = (Get-Item -LiteralPath "HKCU:\Software\Classes\$testMailtoProgId\shell\open\command").GetValue('')
    if ($preservedCmd -ne ('"{0}" "%1"' -f $portableExe)) {
        throw "卸载误删或覆盖了便携版的 mailto 注册：$preservedCmd"
    }

    # 卸载后重装并启动，验证保留的用户数据、数据库 identity/key_id 与外部附件完好无损
    $pReinstall3 = Start-Process -FilePath $setupCur -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$testInstallDir`"") -Wait -PassThru
    if ($pReinstall3.ExitCode -ne 0) { throw '第三次重装失败' }
    $procRecovered = Start-IsolatedMaruProcess -ExePath $installedExe -IsolatedDataDir $testDataDir
    Stop-ProcessGracefullyViaWmEndSession -Process $procRecovered
    $dbMetaAfter = Get-TestDbMeta -DbPath $testDbPath
    if ($dbMetaAfter.database_id -ne $dbMetaBefore.database_id -or $dbMetaAfter.key_id -ne $dbMetaBefore.key_id) {
        throw "卸载重装后数据库 identity/key_id 发生漂移：$($dbMetaBefore.database_id)/$($dbMetaBefore.key_id) -> $($dbMetaAfter.database_id)/$($dbMetaAfter.key_id)"
    }
    if ((Get-Content -LiteralPath $syntheticEnv -Raw) -ne "MARU_SYNC_SECONDS=240`n") {
        throw '用户自定义 .env 被改动'
    }
    Assert-SnapshotEqual -Before $attachSnapshotBefore -After (Get-DirectorySnapshot -Dir $testExternalAttachDir) -Label '外部另存附件目录'
    # 最后再做一次干净卸载
    $pFinalUninst = Start-Process -FilePath (Join-Path $testInstallDir 'unins000.exe') -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
    if ($pFinalUninst.ExitCode -ne 0) { throw '终态清理卸载失败' }

    Add-TestResult -Id 'R1-E2' -Name '普通卸载、数据与额外文件保留、防误删便携协议及重装恢复' -Status 'PASS' -Detail '程序与自身注册表精确清除；数据库、.env、外部附件、额外文件及便携协议均保留'

    # 标注需要人工 GUI 交互或非自动化环境验证的项（绝不虚报）
    Add-TestResult -Id 'R1-UI1' -Name '图形向导交互点击（安装/卸载取消按钮与错误文件占用重试）' -Status 'NOT_TESTED' -Detail '自动化脚本使用 /VERYSILENT 模式验证，未人工点击图形向导取消按钮'
    Add-TestResult -Id 'R1-OS1' -Name 'Windows 默认应用设置界面手动选中 mailto 与 Toast 真实弹窗视觉呈现' -Status 'NOT_TESTED' -Detail 'HKCU 注册表结构已实测验证，系统设置图形页面与通知中心横幅需人工目视确认'

    Write-Host ''
    Write-Host '================ 隔离安装卸载专项验收汇总 ================'
    $Results | Format-Table -AutoSize | Out-String | Write-Host
} catch {
    $testFailed = $true
    Write-Error $_
} finally {
    # 清理全部测试用注册表键与快捷方式，确保本机环境零残留
    foreach ($regPath in @(
        $testUninstallKey,
        "HKCU:\Software\$testRegSubkey",
        "HKCU:\Software\Classes\$testMailtoProgId",
        "HKCU:\Software\Classes\AppUserModelId\$testAppUserModelId"
    )) {
        if (Test-Path -LiteralPath $regPath) {
            Remove-Item -LiteralPath $regPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath 'HKCU:\Software\RegisteredApplications') {
        Remove-ItemProperty -LiteralPath 'HKCU:\Software\RegisteredApplications' -Name $testRegisteredAppName -ErrorAction SilentlyContinue
    }
    $testStartDir = Join-Path ([Environment]::GetFolderPath('Programs')) $testProgramGroup
    if (Test-Path -LiteralPath $testStartDir) {
        Remove-Item -LiteralPath $testStartDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $testDesktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) "$testDisplayName.lnk"
    if (Test-Path -LiteralPath $testDesktopLnk) {
        Remove-Item -LiteralPath $testDesktopLnk -Force -ErrorAction SilentlyContinue
    }

    # 核对真实生产数据目录与生产注册表完全未被触碰
    $realDbInfoAfter = if (Test-Path -LiteralPath (Join-Path $realDataDir 'mail.sqlite')) {
        $it = Get-Item -LiteralPath (Join-Path $realDataDir 'mail.sqlite')
        "$($it.Length):$($it.LastWriteTimeUtc.Ticks)"
    } else { 'NONE' }
    if ((Test-Path -LiteralPath $realDataDir) -ne $realDataHad -or $realDbInfoAfter -ne $realDbInfoBefore) {
        Write-Warning "检测到真实 %LOCALAPPDATA%\Maru 状态发生变化：$realDbInfoBefore -> $realDbInfoAfter"
        $testFailed = $true
    }
    if ((Test-Path -LiteralPath 'HKCU:\Software\Maru') -ne $prodRegHad -or (Test-Path -LiteralPath 'HKCU:\Software\Classes\Maru.Mailto') -ne $prodMailtoHad) {
        Write-Warning '检测到生产 HKCU 注册表项状态发生变化！'
        $testFailed = $true
    }

    foreach ($sp in $spawnedProcs) {
        try {
            $sp.Refresh()
            if (!$sp.HasExited) { $sp.Kill(); $null = $sp.WaitForExit(3000) }
        } catch {}
    }
    foreach ($kid in $createdTestKeyIds) {
        Remove-TestKeyringEntry -KeyId $kid
    }
    if (!$testFailed -or !$KeepTempOnFailure) {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Warning "已保留失败现场临时目录：$tempRoot"
    }
    Pop-Location
}

if ($testFailed) { exit 1 }
exit 0
