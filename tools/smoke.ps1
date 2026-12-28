# Launch only the matching internal build. Use a hidden UI, never start collection.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    $exe=Get-Item -LiteralPath 'target/player/release/matchcheck.exe'
    if($exe.VersionInfo.FileDescription -ne 'MatchCheck - INTERNAL TEST ONLY'){throw 'Wrong build'}
    $version=([version]$exe.VersionInfo.ProductVersion).ToString(3)
    $zip=Get-Item -LiteralPath "dist/MatchCheck-$version-win64-INTERNAL-TEST.zip"
    $expected=(Get-Content -Raw -LiteralPath ($zip.FullName+'.sha256')).Split(' ')[0]
    if((Get-FileHash -LiteralPath $zip.FullName).Hash -ne $expected){throw 'ZIP digest mismatch'}
    $folder=Join-Path $root 'target/player-smoke'
    $null=New-Item -ItemType Directory -Path $folder -Force
    if((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use a regular test folder'}
    $dest=Join-Path $folder '测试 MatchCheck é'
    if(Test-Path -LiteralPath $dest){throw 'Existing extraction. Check the folder before retrying.'}
    $archive=[IO.Compression.ZipFile]::OpenRead($zip.FullName)
    try {
        if($archive.Entries.Count -ne 2 -or !$archive.GetEntry('MatchCheck.exe') -or !$archive.GetEntry('README.txt')){throw 'Wrong archive members'}
    } finally {$archive.Dispose()}
    [IO.Compression.ZipFile]::ExtractToDirectory($zip.FullName,$dest)
    try {
        if((Get-FileHash -LiteralPath (Join-Path $dest 'MatchCheck.exe')).Hash -ne (Get-FileHash -LiteralPath $exe.FullName).Hash){throw 'Unexpected executable'}
        cargo run --locked --offline --example window_smoke
        if($LASTEXITCODE -ne 0){throw 'Player navigation test failed'}
    } finally {
        # Only our two fresh files. Never recur into subdirectories.
        # On some Windows hosts a file handle briefly outlives process exit.
        # Retry only sharing or lock violations. Fail closed on other errors.
        for($attempt=0;;$attempt++){
            try {
                [IO.File]::Delete((Join-Path $dest 'MatchCheck.exe'))
                [IO.File]::Delete((Join-Path $dest 'README.txt'))
                [IO.Directory]::Delete($dest,$false)
                break
            } catch [IO.IOException] {
                if($attempt -ge 20 -or ($_.Exception.HResult -band 0xffff) -notin 32,33){throw}
                Start-Sleep -Milliseconds 100
            }
        }
    }
} finally {Pop-Location}
