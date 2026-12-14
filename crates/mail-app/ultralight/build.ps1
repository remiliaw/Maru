param(
    [Parameter(Mandatory)][string]$Sdk,
    [string]$Output = "$PSScriptRoot\..\..\..\target\release\ultralight"
)
$ErrorActionPreference = 'Stop'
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
    Remove-Item -LiteralPath $compile -Force
    Pop-Location
}
