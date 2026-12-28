# Test-only synthetic binary, never the player EXE. PowerShell 7, x64 Windows.
[CmdletBinding()]
param([switch]$Benchmark,[switch]$SkipBuild)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $Root
try {
    if (!$SkipBuild) {
        cargo build --release --locked --offline --features ui-harness --target-dir target/qa --bin matchcheck
        if ($LASTEXITCODE -ne 0) {throw "Could not build the synthetic test application"}
    }
    $exe=Get-Item -LiteralPath 'target/qa/release/matchcheck.exe'
    if ($exe.VersionInfo.FileDescription -ne 'MatchCheck - DEMO - NO PC CHECK') {throw 'Fixture-only build required'}
    $temp=Join-Path $Root ('target/qa/extract-'+[Guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $temp
    $dest=Join-Path $temp 'Játék 玩家 test 01'
    $zip=Join-Path $temp 'synthetic.zip'
    $archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
    try {$null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$exe.FullName,'MatchCheck.exe')}
    finally {$archive.Dispose()}
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$dest)
    $image=Join-Path $dest 'MatchCheck.exe'
    if ((Get-FileHash -LiteralPath $exe.FullName).Hash -ne (Get-FileHash -LiteralPath $image).Hash) {throw 'Changed on extraction'}
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$image
    $start.WorkingDirectory=$Root
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    $start.Environment['MATCHCHECK_QA']='1'
    $null=$start.Environment.Remove('MATCHCHECK_BENCH')
    $status='target/qa-screens/status.txt'
    if($Benchmark) {
        $start.Environment['MATCHCHECK_BENCH']='1'
        $status='target/qa-screens/benchmark.txt'
    }
    $mark=[datetime]::UtcNow
    $proc=[Diagnostics.Process]::Start($start)
    try {
        if (!$proc.WaitForExit(90000)) { $proc.Kill($true); throw 'Synthetic QA timed out' }
        if ($proc.ExitCode -ne 0) {
            if(Test-Path -LiteralPath 'target/qa-screens/status.txt'){Get-Content -LiteralPath 'target/qa-screens/status.txt'}
            throw "QA exited with code $($proc.ExitCode)"
        }
    } finally { $proc.Dispose() }
    if ((Get-Item -LiteralPath $status).LastWriteTimeUtc -lt $mark.AddSeconds(-1)) {throw 'Stale output'}
    Get-Content -LiteralPath $status
    Write-Output "Synthetic ZIP round trip passed in a Unicode folder."
} finally {Pop-Location}
