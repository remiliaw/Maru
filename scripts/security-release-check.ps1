<#
.SYNOPSIS
    Maru 一键发布安全检查脚本（兼容 Windows PowerShell 5.1 与 PowerShell 7）。
#>
param(
    [switch]$SkipReleaseBuild,
    [string]$UltralightDir
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($UltralightDir)) {
    $UltralightDir = Join-Path $RepoRoot 'target\release\ultralight'
}

$Results = New-Object 'System.Collections.Generic.List[object]'

function Add-CheckResult {
    param(
        [string]$Name,
        [ValidateSet('PASS', 'FAIL', 'SKIP')]
        [string]$Status,
        [string]$Detail
    )
    $Results.Add([pscustomobject]@{
        Check  = $Name
        Status = $Status
        Detail = $Detail
    })
    $tag = ('[{0}]' -f $Status).PadRight(6)
    Write-Host ("{0} {1} - {2}" -f $tag, $Name, $Detail)
}

function Invoke-ExternalCheck {
    param(
        [string]$Name,
        [scriptblock]$Action,
        [string]$SuccessDetail
    )
    try {
        & $Action
        if ($LASTEXITCODE -ne 0) {
            Add-CheckResult -Name $Name -Status 'FAIL' -Detail ("命令退出码 {0}" -f $LASTEXITCODE)
        } else {
            Add-CheckResult -Name $Name -Status 'PASS' -Detail $SuccessDetail
        }
    } catch {
        Add-CheckResult -Name $Name -Status 'FAIL' -Detail $_.Exception.Message
    }
}

Push-Location $RepoRoot
try {
    # 1. cargo fmt
    Invoke-ExternalCheck -Name '格式检查 (cargo fmt)' -SuccessDetail '全部 Rust 代码格式符合规范' -Action {
        & cargo fmt --all -- --check
    }

    # 2. mail-core protocol-only check
    Invoke-ExternalCheck -Name '协议核心独立编译 (mail-protocols)' -SuccessDetail 'mail-core 零 Slint 协议特性编译通过' -Action {
        & cargo check -p mail-core --no-default-features --features mail-protocols --locked
    }

    # 3. clippy
    Invoke-ExternalCheck -Name '严格 Clippy 检查 (-D warnings)' -SuccessDetail '工作区零 Clippy 警告' -Action {
        & cargo clippy --workspace -- -D warnings
    }

    # 4. cargo test
    Invoke-ExternalCheck -Name '全工作区锁定测试 (cargo test)' -SuccessDetail '工作区测试全部通过' -Action {
        & cargo test --workspace --locked
    }

    # 5. Static secret scan
    try {
        $scanRoots = @('crates', 'scripts', '.github', 'docs', 'README.md', 'PLAN.md')
        $patterns = @(
            '-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
            'ghp_[A-Za-z0-9]{36}',
            'github_pat_[A-Za-z0-9_]{20,}',
            'AIza[0-9A-Za-z_-]{35}',
            'GOCSPX-[A-Za-z0-9_-]{20,}',
            'sk-[A-Za-z0-9]{32,}',
            '(?m)^\s*MAIL_PASS\s*=\s*(?!\s*$)(?!你的)(?!<)[A-Za-z0-9!@#$%^&*_+\-=]{6,}',
            '(?m)^\s*MARU_GOOGLE_CLIENT_SECRET\s*=\s*(?!\s*$)(?!你的)(?!<)[A-Za-z0-9._\-]{8,}'
        )
        $combinedRegex = '(' + ($patterns -join '|') + ')'
        $hits = New-Object 'System.Collections.Generic.List[string]'
        $filesToScan = New-Object 'System.Collections.Generic.List[IO.FileInfo]'
        foreach ($item in $scanRoots) {
            $full = Join-Path $RepoRoot $item
            if (Test-Path -LiteralPath $full -PathType Container) {
                Get-ChildItem -LiteralPath $full -Recurse -File | ForEach-Object {
                    if ($_.Extension -notin @('.png', '.jpg', '.jpeg', '.ico', '.exe', '.dll', '.dat', '.sqlite', '.db')) {
                        $filesToScan.Add($_)
                    }
                }
            } elseif (Test-Path -LiteralPath $full -PathType Leaf) {
                $filesToScan.Add((Get-Item -LiteralPath $full))
            }
        }
        foreach ($file in $filesToScan) {
            $content = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction SilentlyContinue
            if ($null -ne $content -and $content -match $combinedRegex) {
                $hits.Add($file.FullName.Substring($RepoRoot.Length + 1))
            }
        }
        if ($hits.Count -gt 0) {
            Add-CheckResult -Name '源码敏感凭据静态扫描' -Status 'FAIL' -Detail ("发现疑似凭据匹配: {0}" -f ($hits -join ', '))
        } else {
            Add-CheckResult -Name '源码敏感凭据静态扫描' -Status 'PASS' -Detail ("已扫描 {0} 个文件，零硬编码密钥/令牌" -f $filesToScan.Count)
        }
    } catch {
        Add-CheckResult -Name '源码敏感凭据静态扫描' -Status 'FAIL' -Detail $_.Exception.Message
    }

    # 6. Ultralight manifest verification
    $verifyScript = Join-Path $RepoRoot 'crates\mail-app\ultralight\build.ps1'
    $helperPath = Join-Path $UltralightDir 'maru-render.exe'
    $pinnedHelperSha = $null
    $pinnedHelperSize = $null
    if (Test-Path -LiteralPath $UltralightDir -PathType Container) {
        Invoke-ExternalCheck -Name 'Ultralight SDK SHA-256 清单校验' -SuccessDetail ("清单校验通过 ({0})" -f $UltralightDir) -Action {
            & $verifyScript -VerifyOnly -Output $UltralightDir
        }
        if (Test-Path -LiteralPath $helperPath -PathType Leaf) {
            $pinnedHelperSha = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $pinnedHelperSize = [string](Get-Item -LiteralPath $helperPath).Length
        }
    } else {
        Add-CheckResult -Name 'Ultralight SDK SHA-256 清单校验' -Status 'SKIP' -Detail ("目录不存在: {0}" -f $UltralightDir)
    }

    # 7. Release build & PE GUI subsystem check
    if ($SkipReleaseBuild) {
        Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'SKIP' -Detail '已传入 -SkipReleaseBuild'
    } else {
        $oldSha = $env:MARU_RENDER_SHA256
        $oldSize = $env:MARU_RENDER_SIZE
        $oldReq = $env:MARU_REQUIRE_PINNED_HELPER
        try {
            if ($pinnedHelperSha -and $pinnedHelperSize) {
                $env:MARU_RENDER_SHA256 = $pinnedHelperSha
                $env:MARU_RENDER_SIZE = $pinnedHelperSize
                $env:MARU_REQUIRE_PINNED_HELPER = '1'
            }
            & cargo build --release --locked -p mail-app
            if ($LASTEXITCODE -ne 0) {
                Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail ("cargo build --release 失败，退出码 {0}" -f $LASTEXITCODE)
            } else {
                $exe = Join-Path $RepoRoot 'target\release\mail-app.exe'
                if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {
                    Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail '未找到 target\release\mail-app.exe'
                } else {
                    $fs = [IO.File]::OpenRead($exe)
                    try {
                        $buf = New-Object byte[] 4096
                        $read = $fs.Read($buf, 0, $buf.Length)
                    } finally {
                        $fs.Dispose()
                    }
                    if ($read -lt 128 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) {
                        Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail '无效的 MZ 可执行文件头'
                    } else {
                        $peOffset = [BitConverter]::ToInt32($buf, 0x3C)
                        if ($peOffset -lt 0 -or ($peOffset + 96) -gt $read) {
                            Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail 'PE 头偏移越界'
                        } elseif ($buf[$peOffset] -ne 0x50 -or $buf[$peOffset + 1] -ne 0x45 -or $buf[$peOffset + 2] -ne 0 -or $buf[$peOffset + 3] -ne 0) {
                            Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail '无效的 PE 签名'
                        } else {
                            $subsystem = [BitConverter]::ToUInt16($buf, $peOffset + 24 + 68)
                            if ($subsystem -eq 2) {
                                $sizeMb = [Math]::Round((Get-Item -LiteralPath $exe).Length / 1MB, 2)
                                $appSha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
                                $sig = Get-AuthenticodeSignature -FilePath $exe -ErrorAction SilentlyContinue
                                $sigInfo = if ($sig) { $sig.Status.ToString() } else { 'Unknown' }
                                $pinInfo = if ($pinnedHelperSha) { "已嵌入辅助程序固定哈希 $($pinnedHelperSha.Substring(0, 12))..." } else { '未固定辅助程序哈希' }
                                Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'PASS' -Detail ("Subsystem=2 (Windows GUI)，体积 {0} MiB，{1}，Authenticode={2}，SHA256={3}" -f $sizeMb, $pinInfo, $sigInfo, $appSha)
                            } else {
                                Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail ("Subsystem={0}，预期为 2 (GUI)" -f $subsystem)
                            }
                        }
                    }
                }
            }
        } catch {
            Add-CheckResult -Name 'Release 构建与 PE GUI 子系统检查' -Status 'FAIL' -Detail $_.Exception.Message
        } finally {
            $env:MARU_RENDER_SHA256 = $oldSha
            $env:MARU_RENDER_SIZE = $oldSize
            $env:MARU_REQUIRE_PINNED_HELPER = $oldReq
        }
    }

    # 8. cargo-audit
    $auditCmd = Get-Command cargo-audit -ErrorAction SilentlyContinue
    if ($null -eq $auditCmd) {
        Add-CheckResult -Name '依赖漏洞扫描 (cargo-audit)' -Status 'SKIP' -Detail '未安装 cargo-audit'
    } else {
        Invoke-ExternalCheck -Name '依赖漏洞扫描 (cargo-audit)' -SuccessDetail 'RustSec 漏洞库检查通过' -Action {
            & cargo audit
        }
    }

    # 9. cargo-deny
    $denyCmd = Get-Command cargo-deny -ErrorAction SilentlyContinue
    if ($null -eq $denyCmd) {
        Add-CheckResult -Name '供应链策略检查 (cargo-deny)' -Status 'SKIP' -Detail '未安装 cargo-deny'
    } else {
        Invoke-ExternalCheck -Name '供应链策略检查 (cargo-deny)' -SuccessDetail 'deny.toml 策略检查通过' -Action {
            & cargo deny --locked check
        }
    }

    Write-Host ''
    Write-Host '================ 发布安全检查汇总 ================'
    $Results | Format-Table -AutoSize | Out-String | Write-Host

    $failed = @($Results | Where-Object { $_.Status -eq 'FAIL' })
    $skipped = @($Results | Where-Object { $_.Status -eq 'SKIP' })
    Write-Host ("总计: {0} 项 | 通过: {1} | 跳过: {2} | 失败: {3}" -f $Results.Count, ($Results.Count - $failed.Count - $skipped.Count), $skipped.Count, $failed.Count)
    if ($failed.Count -gt 0) {
        exit 1
    }
    exit 0
} finally {
    Pop-Location
}
