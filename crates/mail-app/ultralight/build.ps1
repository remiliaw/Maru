param(
    [string]$Sdk,
    [string]$Output = "$PSScriptRoot\..\..\..\target\release\ultralight",
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoint {
    param([Parameter(Mandatory)][string]$TargetPath)
    $item = Get-Item -LiteralPath $TargetPath -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point / symlink in Ultralight runtime: $TargetPath"
    }
    return $item
}

function Test-UltralightManifest {
    param([Parameter(Mandatory)][string]$RuntimeDir)
    $manifestPath = Join-Path $PSScriptRoot 'manifest.json'
    if (!(Test-Path -LiteralPath $manifestPath)) {
        throw "Missing Ultralight manifest: $manifestPath"
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $resolvedDir = (Resolve-Path -LiteralPath $RuntimeDir).Path
    $null = Assert-NoReparsePoint -TargetPath $resolvedDir

    $helperPath = Join-Path $resolvedDir $manifest.helper_binary
    if (!(Test-Path -LiteralPath $helperPath -PathType Leaf)) {
        throw "Missing Ultralight helper binary: $helperPath"
    }
    $null = Assert-NoReparsePoint -TargetPath $helperPath

    foreach ($sub in @('assets', 'assets\resources', 'license')) {
        $subPath = Join-Path $resolvedDir $sub
        if (Test-Path -LiteralPath $subPath) {
            $null = Assert-NoReparsePoint -TargetPath $subPath
        }
    }

    $entries = @()
    $entries += $manifest.runtime_files
    $entries += $manifest.license_files
    foreach ($entry in $entries) {
        $rel = ($entry.path -replace '/', '\')
        $fullPath = Join-Path $resolvedDir $rel
        if (!(Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "Missing Ultralight SDK file: $rel"
        }
        $item = Assert-NoReparsePoint -TargetPath $fullPath
        if ([int64]$item.Length -ne [int64]$entry.size) {
            throw "Ultralight SDK size mismatch for ${rel}: expected $($entry.size), got $($item.Length)"
        }
        $actualHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedHash = ([string]$entry.sha256).ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "Ultralight SDK SHA-256 mismatch for ${rel}: expected $expectedHash, got $actualHash"
        }
    }
    Write-Output ("Ultralight {0} ({1}) manifest verified: {2} files ok ({3})" -f $manifest.version, $manifest.platform, $entries.Count, $resolvedDir)
}

if ($VerifyOnly) {
    Test-UltralightManifest -RuntimeDir $Output
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Sdk)) {
    throw 'Specify -Sdk <UltralightSdkDir> or pass -VerifyOnly.'
}

$Sdk = (Resolve-Path -LiteralPath $Sdk).Path
if ((Get-Content "$Sdk\VERSION.txt" -Raw).Trim() -ne '2.0.0-beta.3') {
    throw 'Expected Ultralight 2.0.0-beta.3 Windows x64 SDK'
}
$vs = & "$([Environment]::GetFolderPath('ProgramFilesX86'))\Microsoft Visual Studio\Installer\vswhere.exe" -products '*' -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Install the MSVC x64 build tools first.' }
$Output = (New-Item -ItemType Directory -Path $Output -Force).FullName
$compile = Join-Path $Output 'compile.cmd'
@"
@call "$vs\VC\Auxiliary\Build\vcvars64.bat" >nul
@if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /O2 /MD /I"$Sdk\include" "$PSScriptRoot\reader.cpp" /Fe:maru-render.exe /link /LIBPATH:"$Sdk\lib" Ultralight.lib AppCore.lib WebCore.lib UltralightCore.lib
"@ | Set-Content $compile -Encoding ascii
Push-Location $Output
try {
    & $compile
    if ($LASTEXITCODE -ne 0) { throw 'Ultralight helper compilation failed' }
    Copy-Item "$Sdk\bin\*.dll" $Output -Force
    $assets = New-Item -ItemType Directory -Path (Join-Path $Output "assets") -Force
    Copy-Item "$Sdk\resources" $assets.FullName -Recurse -Force
    Copy-Item "$Sdk\license" $Output -Recurse -Force
} finally {
    Remove-Item -LiteralPath $compile -Force -ErrorAction SilentlyContinue
    Pop-Location
}
Test-UltralightManifest -RuntimeDir $Output
