# Windows PowerShell 7. Run from the workspace root after building the helper.
param([ValidateRange(1,1000)][int]$Rounds = 1)
$frames = 60 * $Rounds
$idleFrame = $frames + 1
$ErrorActionPreference = 'Stop'
$renderer = (Resolve-Path 'target/release/ultralight/maru-render.exe').Path
$artifacts = cargo test --release --locked -p mail-app --no-run --message-format=json
if ($LASTEXITCODE -ne 0) { throw 'Could not build the release test executable.' }
$test = $artifacts | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.executable -and $_.target.name -eq 'mail-app' } |
    Select-Object -First 1 -ExpandProperty executable
if (!$test) { throw 'Missing mail-app test executable.' }
if (Get-Process -Name mail-app,maru-render -ErrorAction SilentlyContinue) {
    throw 'Close Maru before sampling so unrelated helper processes are not counted.'
}

$dir = (New-Item -ItemType Directory -Path "target/reader-run-$([guid]::NewGuid())").FullName
$log = Join-Path $dir 'frames.log'
$errors = Join-Path $dir 'errors.log'
$oldRounds = $env:MARU_STRESS_ROUNDS
$previous = $env:MARU_TEST_RENDERER
try {
    $env:MARU_STRESS_ROUNDS = $Rounds
    $env:MARU_TEST_RENDERER = $renderer
    $process = Start-Process -FilePath $test -ArgumentList 'cached_reader_stress','--ignored','--nocapture' -WindowStyle Hidden -PassThru -RedirectStandardOutput $log -RedirectStandardError $errors
    $null = $process.Handle
} finally {
    $env:MARU_STRESS_ROUNDS = $oldRounds
    $env:MARU_TEST_RENDERER = $previous
}

$samples = [Collections.Generic.List[object]]::new()
$frame = 0
$clock = [Diagnostics.Stopwatch]::StartNew()
while (!$process.HasExited) {
    $process.Refresh()
    $main = $process.WorkingSet64
    $privateBytes = $process.PrivateMemorySize64
    $helper = 0L
    $helperId = 0
    foreach ($child in [Diagnostics.Process]::GetProcessesByName('maru-render')) {
        try {
            if (!$child.HasExited -and $child.MainModule.FileName -eq $renderer) {
                $helperId = $child.Id
                $helper += $child.WorkingSet64
            }
        } catch [InvalidOperationException] {
            # The short-lived helper exited between enumeration and sampling.
        } catch [ComponentModel.Win32Exception] {
            if (!$child.HasExited) { throw }
        } finally { $child.Dispose() }
    }
    foreach ($line in (Get-Content -LiteralPath $log -Tail 5 -ErrorAction SilentlyContinue)) {
        if ($line -match '^frame (\d+) ') { $frame = [int]$Matches[1] }
        if ($line -match '^latency_ms') { $frame = $frames }
        if ($line -eq 'idle') { $frame = $idleFrame }
    }
    if ($main -gt 0) {
        $samples.Add([pscustomobject]@{
            time = $clock.ElapsedMilliseconds
            frame = $frame
            main = $main
            privateBytes = $privateBytes
            helperId = $helperId
            helper = $helper
            combined = $main + $helper
        })
    }
    Start-Sleep -Milliseconds 8
}
$process.WaitForExit()
$samples | Export-Csv -Path (Join-Path $dir 'working-set.csv')
Write-Output "Timing and byte samples saved in $dir"
if ($process.ExitCode -ne 0 -or $frame -ne $idleFrame) {
    Get-Content $errors -Tail 10
    throw 'Reader benchmark did not complete all frames and the idle phase.'
}
Get-Content $log | Select-String '^latency_ms'
$peak = ($samples | Measure-Object combined -Maximum).Maximum
$helperPeak = ($samples | Measure-Object helper -Maximum).Maximum
if (!$helperPeak) { throw 'No Ultralight samples captured.' }
$idle = ($samples | Where-Object frame -eq $idleFrame | Measure-Object combined -Average).Average
'Sampled combined peak {0:N2} MiB, post-read idle mean {1:N2} MiB' -f ($peak / 1MB), ($idle / 1MB)

$ids = @($samples | Where-Object helperId -gt 0 | Select-Object -ExpandProperty helperId -Unique)
$settled = @($samples | Where-Object frame -eq $frames)
$warm = @($settled | Where-Object helper -gt 0)
if (!$settled.Count -or !$warm.Count -or $ids.Count -ge $frames) { throw 'Helper reuse was not observed.' }
if ($settled[-1].helper -gt 0 -or ($samples | Where-Object { $_.frame -eq $idleFrame -and $_.helper -gt 0 })) {
    throw 'Helper did not exit after the idle timeout.'
}
'Observed {0} helper processes, last helper retained for about {1} ms' -f $ids.Count, ($warm[-1].time - $settled[0].time)
