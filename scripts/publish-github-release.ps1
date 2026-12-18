<#
.SYNOPSIS
    通过 GitHub REST API 创建/验证并发布 Maru GitHub Pre-release（支持草稿、资产校验与公开下载回验）。
    绝不在源码、日志或远程配置中写入任何 Token。
#>
param(
    [string]$Tag,
    [string]$DistDir,
    [string]$NotesFile,
    [string]$Title,
    [string]$Repo = 'remiliaw/Maru',
    [switch]$Publish
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Get-WorkspaceVersion {
    $cargoToml = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw -Encoding UTF8
    if ($cargoToml -notmatch '(?ms)\[workspace\.package\].*?^\s*version\s*=\s*"([^"]+)"') {
        throw '无法从 Cargo.toml 读取工作区版本号'
    }
    return $Matches[1].Trim()
}

function Get-GitHubTokenInMemory {
    if (![string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        return $env:GITHUB_TOKEN.Trim()
    }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $psi.Arguments = 'credential fill'
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Write("protocol=https`nhost=github.com`n`n")
    $proc.StandardInput.Close()
    $out = $proc.StandardOutput.ReadToEnd()
    $err = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "无法从 Git 凭据管理器获取 GitHub 身份信息（exit=$($proc.ExitCode)）：$err"
    }
    foreach ($line in ($out -split "`r?`n")) {
        if ($line -match '^password=(.+)$') {
            return $Matches[1].Trim()
        }
    }
    throw 'Git 凭据管理器未返回可用 password/token，请先登录 GitHub 或设置 GITHUB_TOKEN。'
}

function Invoke-GitHubApi {
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][hashtable]$Headers,
        [object]$BodyObject
    )
    $params = @{
        Method  = $Method
        Uri     = $Uri
        Headers = $Headers
    }
    if ($null -ne $BodyObject) {
        $json = $BodyObject | ConvertTo-Json -Depth 10
        $params.Body = [Text.Encoding]::UTF8.GetBytes($json)
        $params.ContentType = 'application/json; charset=utf-8'
    }
    Invoke-RestMethod @params
}

$token = $null
$verifyTempDir = $null
Push-Location $RepoRoot
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $version = Get-WorkspaceVersion
    if ([string]::IsNullOrWhiteSpace($Tag)) { $Tag = "v$version" }
    if ([string]::IsNullOrWhiteSpace($DistDir)) { $DistDir = Join-Path $RepoRoot "dist\$Tag" }
    if ([string]::IsNullOrWhiteSpace($Title)) {
        $Title = "Maru $version — Windows 首个公开测试版"
    }

    $sumsPath = Join-Path $DistDir 'SHA256SUMS.txt'
    if (!(Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        throw "缺少校验文件：$sumsPath"
    }
    $expectedHashes = @{}
    foreach ($line in (Get-Content -LiteralPath $sumsPath -Encoding UTF8)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $expectedHashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
        }
    }
    if ($expectedHashes.Count -lt 2) {
        throw "SHA256SUMS.txt 条目不足：$sumsPath"
    }
    foreach ($name in $expectedHashes.Keys) {
        $filePath = Join-Path $DistDir $name
        if (!(Test-Path -LiteralPath $filePath -PathType Leaf)) {
            throw "缺少待上传资产：$filePath"
        }
        $actualHash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHashes[$name]) {
            throw "上传前本地哈希校验失败：$name ($actualHash != $($expectedHashes[$name]))"
        }
    }
    $sumsHash = (Get-FileHash -LiteralPath $sumsPath -Algorithm SHA256).Hash.ToLowerInvariant()

    $notesBody = if (![string]::IsNullOrWhiteSpace($NotesFile)) {
        Get-Content -LiteralPath $NotesFile -Raw -Encoding UTF8
    } else {
        "Maru $version Windows 11 x64 Pre-release. See SHA256SUMS.txt for asset checksums."
    }

    $headSha = (& git rev-parse HEAD).Trim()
    $tagSha = (& git rev-list -n 1 $Tag 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($tagSha)) {
        throw "本地未找到 Git 标签 $Tag，请先创建并推送标签。"
    }
    $tagSha = $tagSha.Trim()
    if ($tagSha -ne $headSha) {
        Write-Warning "标签 $Tag 指向 $tagSha，当前 HEAD 为 $headSha。"
    }

    $token = Get-GitHubTokenInMemory
    $headers = @{
        'Authorization'        = "Bearer $token"
        'Accept'               = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2022-11-28'
        'User-Agent'           = 'Maru-Release-Publisher'
    }

    Write-Host "==> 检查远程仓库现有 Releases 与标签 ($Repo / $Tag)..."
    $existingReleases = Invoke-GitHubApi -Method 'GET' -Uri "https://api.github.com/repos/$Repo/releases?per_page=30" -Headers $headers
    $matched = @($existingReleases | Where-Object { $_.tag_name -eq $Tag })
    if ($matched.Count -gt 0) {
        $rel = $matched[0]
        if (!$rel.draft) {
            throw "远程已存在非草稿 Release ($Tag)，拒绝覆盖或修改现有公开发布！"
        }
        Write-Host "    发现已有 Draft Release (id=$($rel.id))，将验证或补全其状态。"
    } else {
        Write-Host '==> 检查 GitHub Actions 最近一次检查状态...'
        try {
            $runs = Invoke-GitHubApi -Method 'GET' -Uri "https://api.github.com/repos/$Repo/actions/runs?head_sha=$tagSha&per_page=10" -Headers $headers
            if ($runs.workflow_runs.Count -gt 0) {
                foreach ($r in $runs.workflow_runs) {
                    Write-Host ("    Workflow '{0}': status={1}, conclusion={2}" -f $r.name, $r.status, $r.conclusion)
                    if ($r.status -eq 'completed' -and $r.conclusion -notin @('success', 'neutral', 'skipped')) {
                        throw "GitHub Actions 安全检查失败：$($r.name) conclusion=$($r.conclusion) ($($r.html_url))"
                    }
                }
            } else {
                Write-Host '    暂未查询到对应 commit 的 workflow runs（可能刚推送或尚未触发）。'
            }
        } catch {
            if ($_.Exception.Message -like '*GitHub Actions 安全检查失败*') { throw }
            Write-Warning ("查询 Actions 状态时遇到非致命问题：{0}" -f $_.Exception.Message)
        }

        Write-Host '==> 创建 Draft Pre-release...'
        $rel = Invoke-GitHubApi -Method 'POST' -Uri "https://api.github.com/repos/$Repo/releases" -Headers $headers -BodyObject @{
            tag_name               = $Tag
            target_commitish       = $tagSha
            name                   = $Title
            body                   = $notesBody
            draft                  = $true
            prerelease             = $true
            generate_release_notes = $false
        }
    }

    $uploadBase = ($rel.upload_url -replace '\{\?name,label\}$', '')
    $filesToUpload = @()
    foreach ($name in ($expectedHashes.Keys | Sort-Object)) {
        $filesToUpload += (Join-Path $DistDir $name)
    }
    $filesToUpload += $sumsPath

    foreach ($filePath in $filesToUpload) {
        $fileName = [IO.Path]::GetFileName($filePath)
        $existingAsset = @($rel.assets | Where-Object { $_.name -eq $fileName })
        if ($existingAsset.Count -gt 0 -and $existingAsset[0].state -eq 'uploaded' -and $existingAsset[0].size -eq (Get-Item -LiteralPath $filePath).Length) {
            Write-Host "    资产已存在且大小一致，跳过上传：$fileName"
            continue
        }
        if ($existingAsset.Count -gt 0) {
            Invoke-GitHubApi -Method 'DELETE' -Uri "https://api.github.com/repos/$Repo/releases/assets/$($existingAsset[0].id)" -Headers $headers | Out-Null
        }
        $contentType = if ($fileName -like '*.txt') { 'text/plain; charset=utf-8' } else { 'application/octet-stream' }
        $uploadUri = "{0}?name={1}" -f $uploadBase, [Uri]::EscapeDataString($fileName)
        Write-Host ("    上传资产：{0} ({1} 字节)..." -f $fileName, (Get-Item -LiteralPath $filePath).Length)
        $uploadHeaders = $headers.Clone()
        $uploadHeaders['Content-Type'] = $contentType
        $null = Invoke-RestMethod -Method Post -Uri $uploadUri -Headers $uploadHeaders -InFile $filePath
    }

    $rel = Invoke-GitHubApi -Method 'GET' -Uri "https://api.github.com/repos/$Repo/releases/$($rel.id)" -Headers $headers
    $expectedAssetCount = $filesToUpload.Count
    if ($rel.assets.Count -ne $expectedAssetCount) {
        throw "Release 资产数量异常：预期 $expectedAssetCount，实际 $($rel.assets.Count)"
    }
    foreach ($filePath in $filesToUpload) {
        $fileName = [IO.Path]::GetFileName($filePath)
        $fileLen = (Get-Item -LiteralPath $filePath).Length
        $asset = @($rel.assets | Where-Object { $_.name -eq $fileName }) | Select-Object -First 1
        if (!$asset -or $asset.state -ne 'uploaded' -or [int64]$asset.size -ne [int64]$fileLen) {
            throw "Release 资产校验失败：$fileName"
        }
    }

    if ($Publish) {
        Write-Host '==> 正式公开发布 Pre-release (draft=false, prerelease=true)...'
        $rel = Invoke-GitHubApi -Method 'PATCH' -Uri "https://api.github.com/repos/$Repo/releases/$($rel.id)" -Headers $headers -BodyObject @{
            draft      = $false
            prerelease = $true
            name       = $Title
            body       = $notesBody
        }
        if ($rel.draft -or !$rel.prerelease) {
            throw "Release 状态异常：draft=$($rel.draft), prerelease=$($rel.prerelease)"
        }

        Write-Host '==> 从公开 Release 下载全部资产至独立临时目录并重算 SHA-256...'
        $verifyTempDir = Join-Path ([IO.Path]::GetTempPath()) ("maru-release-verify-" + [Guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $verifyTempDir -Force
        $publicRel = Invoke-RestMethod -Method Get -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers @{ 'User-Agent' = 'Maru-Release-Verifier'; 'Accept' = 'application/vnd.github+json' }
        foreach ($asset in $publicRel.assets) {
            $dlPath = Join-Path $verifyTempDir $asset.name
            Write-Host "    下载验证：$($asset.browser_download_url)"
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $dlPath -UseBasicParsing
            $dlHash = (Get-FileHash -LiteralPath $dlPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($asset.name -eq 'SHA256SUMS.txt') {
                if ($dlHash -ne $sumsHash) { throw "公开下载 SHA256SUMS.txt 哈希不匹配：$dlHash != $sumsHash" }
            } else {
                if ($dlHash -ne $expectedHashes[$asset.name]) {
                    throw "公开下载 $($asset.name) 哈希不匹配：$dlHash != $($expectedHashes[$asset.name])"
                }
            }
            Write-Host ("    [OK] {0} SHA-256 = {1}" -f $asset.name, $dlHash)
        }
    }

    Write-Host ''
    Write-Host ("Release URL : {0}" -f $rel.html_url)
    Write-Host ("Draft       : {0} | Prerelease : {1}" -f $rel.draft, $rel.prerelease)
    foreach ($asset in $rel.assets) {
        Write-Host ("Asset       : {0} ({1} bytes) -> {2}" -f $asset.name, $asset.size, $asset.browser_download_url)
    }
} finally {
    $token = $null
    if ($verifyTempDir -and (Test-Path -LiteralPath $verifyTempDir)) {
        Remove-Item -LiteralPath $verifyTempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
