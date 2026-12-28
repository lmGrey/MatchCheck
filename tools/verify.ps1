# Run synthetic checks only. Never starts a real collection.
[CmdletBinding()]
param([switch]$NativeFiles,[switch]$Browser,[switch]$Benchmark,[switch]$Controlled)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
$incremental=$env:CARGO_INCREMENTAL
function Invoke-MatchCheckCargo {
    & cargo @args
    if ($LASTEXITCODE -ne 0) {throw "cargo $args failed"}
}
try {
    $env:CARGO_INCREMENTAL='0'
    & "$PSScriptRoot/check-public.ps1"
    Invoke-MatchCheckCargo fmt --all '--' --check
    Invoke-MatchCheckCargo clippy --locked --offline --all-targets '--' -D warnings
    Invoke-MatchCheckCargo clippy --locked --offline --all-targets --features ui-harness '--' -D warnings
    Invoke-MatchCheckCargo test --locked --offline --all-targets --quiet
    Invoke-MatchCheckCargo test --locked --offline --features ui-harness --test receipts --quiet
    if ($NativeFiles) {
        Invoke-MatchCheckCargo test --locked --offline --lib filecheck:: '--' --include-ignored
    }
    if($Controlled) {
        Invoke-MatchCheckCargo test --locked --offline --lib windows_file_queries '--' --ignored
        & "$PSScriptRoot/controlled.ps1"
    }
    Invoke-MatchCheckCargo run --locked --offline --example ipc_check
    & "$PSScriptRoot/fixture.ps1"
    if ($Benchmark) {& "$PSScriptRoot/fixture.ps1" -SkipBuild -Benchmark}
    if ($Browser) {
        & node "$PSScriptRoot/referee-test.mjs"
        if($LASTEXITCODE -ne 0){throw 'Offline referee desk tests failed'}
        & "$PSScriptRoot/preview.ps1"
        & node "$PSScriptRoot/preview-test.mjs"
        if($LASTEXITCODE -ne 0){throw 'Offline walkthrough tests failed'}
    }
    Write-Output 'Selected checks passed. No live PC evidence was queried.'
} finally {
    $env:CARGO_INCREMENTAL=$incremental
    Pop-Location
}
