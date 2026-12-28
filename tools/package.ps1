# PowerShell 7. Creates an unsigned, internal-only archive. Never publishes.
[CmdletBinding()]
param([switch]$IncludeSources)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'artifacts.ps1')
Push-Location -LiteralPath $Root
function Get-MatchCheckBytesHash([byte[]]$Data){
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Data)).ToLowerInvariant()
}
function Read-MatchCheckNotice([string]$File,[string]$Expected){
    $item=Get-Item -LiteralPath $File -Force
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 8KB){
        throw 'Expected a regular dependency notice'
    }
    $body=[IO.File]::ReadAllText($item.FullName).Replace("`r`n","`n").TrimEnd()
    if((Get-MatchCheckBytesHash ([Text.Encoding]::UTF8.GetBytes($body))) -ne $Expected){
        throw 'Review upstream dependency notices for this toolchain before packaging'
    }
    return $body
}
function Get-MatchCheckComponentNotices {
    # Resolve only the two locked libraries and the pinned compiler's local
    # notice template. These notices belong to the named components only.
    $meta=cargo metadata --offline --locked --format-version 1
    if($LASTEXITCODE){throw 'Cannot read locked Cargo metadata'}
    $packages=($meta | ConvertFrom-Json).packages
    $expected=@{'windows-sys'='0.61.2';'windows-link'='0.2.1'}
    foreach($name in $expected.Keys){
        $component=@($packages | Where-Object { $_.name -ceq $name -and $_.version -ceq $expected[$name] })
        if($component.Count -ne 1){throw 'Unexpected Windows dependency versions'}
        $file=Join-Path (Split-Path -Parent $component[0].manifest_path) 'license-mit'
        $windows=Read-MatchCheckNotice $file 'd9a1b1e30d633d5732ea18e3cba9538d293ebc53e1a9e4e96ab739e0c5c4f1cb'
    }
    $sysroot=rustc --print sysroot
    if($LASTEXITCODE){throw 'Cannot locate the pinned Rust toolchain'}
    $file=Join-Path $sysroot 'share/doc/rust/licenses/MIT.txt'
    $rust=Read-MatchCheckNotice $file 'c3b1b78bc8bd3ea13aa4bc9778442d16560270afa235006d816e5e88cef24db4'
    $rust=$rust.Replace('<year> <copyright holders>','The Rust Project Contributors')
    return "Third-party notices for the internal Windows build only`n`nMicrosoft windows-sys and windows-link`n`n$windows`n`nRust standard library`n`n$rust"
}
function Write-MatchCheckArchive([string]$Name,[Collections.IDictionary]$Contents){
    $path=Join-Path $Root ('dist/'+$Name+'.zip')
    $memory=[IO.MemoryStream]::new()
    $archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
    try {
        foreach($key in $Contents.Keys){
            if($key -match '(^/|:|\\|(^|/)\.\.(/|$))'){throw "Bad ZIP name: $key"}
            $entry=$archive.CreateEntry($key,[IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime=[DateTimeOffset]'2026-12-28T00:00:00+00:00'
            $stream=$entry.Open()
            try {$stream.Write($Contents[$key],0,$Contents[$key].Length)} finally {$stream.Dispose()}
        }
    } finally {$archive.Dispose()}
    $bytes=$memory.ToArray()
    $memory.Dispose()
    if ($bytes.Length -gt 5MB) {throw "Exceeded 5 MiB target"}
    # Verify each decompressed entry and reject extras, including scripts.
    $stream=[IO.MemoryStream]::new($bytes,$false)
    $reader=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
    try {
        if ($reader.Entries.Count -ne $Contents.Count){throw 'Incorrect ZIP member count'}
        foreach($k in $Contents.Keys){
            $entry=$reader.GetEntry($k)
            if(!$entry){throw "Missing $k"}
            $unpacked=[IO.MemoryStream]::new()
            $file=$entry.Open()
            try {$file.CopyTo($unpacked)} finally {$file.Dispose()}
            $actual=Get-MatchCheckBytesHash $unpacked.ToArray()
            $unpacked.Dispose()
            if($actual -ne (Get-MatchCheckBytesHash $Contents[$k])) {throw "Changed $k"}
        }
    } finally {$reader.Dispose();$stream.Dispose()}
    Write-MatchCheckOutput -Path $path -Bytes $bytes
    $hash=Get-MatchCheckBytesHash $bytes
    if((Get-FileHash -LiteralPath $path).Hash -ne $hash){throw 'Disk checksum mismatch'}
    $checksum=[Text.Encoding]::ASCII.GetBytes("$hash  $Name.zip"+[Environment]::NewLine)
    Write-MatchCheckOutput -Path ($path+'.sha256') -Bytes $checksum
    Write-Output "$Name.zip   $($bytes.Length) bytes   SHA256 $hash"
}
try {
    $env:CARGO_INCREMENTAL='0'
    if($IncludeSources){$paths=@(& (Join-Path $PSScriptRoot 'check-public.ps1') -PassThru)}
    $refs=(Get-Content -LiteralPath resources/activision-2021.sha256) -join ([char]10)
    if((Get-MatchCheckBytesHash ([Text.Encoding]::ASCII.GetBytes($refs))) -ne 'a7517fbfcd0940c070abfb3735686d1424c0f7606736f2816f152e8c458af7a9'){throw 'Review and pin any new reference set before packaging'}
    $catalog=Get-Content -Raw -LiteralPath src/catalog.rs
    $catalogLines=@([regex]::Match($catalog,'DRIVER_RULE: &str = "([0-9a-f-]+)"').Groups[1].Value)
    $catalogRows=[regex]::Matches($catalog,'\("([A-Za-z0-9:!/]+)", "([0-9-]+)"\)')
    foreach($row in $catalogRows){$catalogLines+=$row.Groups[1].Value+([char]9)+$row.Groups[2].Value}
    $catalogHash=Get-MatchCheckBytesHash ([Text.Encoding]::ASCII.GetBytes(($catalogLines -join ([char]10))))
    if($catalogRows.Count -ne 14 -or $catalogHash -ne 'fc74020b75e7969f223ed18c00ff1473eee48e376cef2dbcea8fd92096d88637'){throw 'Unreviewed catalog or order change'}
    cargo build --locked --offline --release --no-default-features --bin matchcheck --target-dir target/player
    if($LASTEXITCODE -ne 0){throw 'Build failed'}
    $exe=Get-Item -LiteralPath target/player/release/matchcheck.exe
    $ver=$exe.VersionInfo
    if($ver.FileDescription -ne 'MatchCheck - INTERNAL TEST ONLY' -or $ver.ProductName -ne 'MatchCheck'){throw 'Wrong build type'}
    $version=([version]$ver.ProductVersion).ToString(3)
    $data=[IO.File]::ReadAllBytes($exe.FullName)
    $hdr=[BitConverter]::ToInt32($data,0x3c)
    $opt=$hdr+24
    if([BitConverter]::ToUInt32($data,$hdr) -ne 0x4550 -or [BitConverter]::ToUInt16($data,$hdr+4) -ne 0x8664 -or
       [BitConverter]::ToUInt16($data,$opt) -ne 0x20B -or [BitConverter]::ToUInt16($data,$opt+68) -ne 2){throw 'Expected x64 PE32+ GUI image'}
    if(([BitConverter]::ToUInt16($data,$opt+70) -band 0x4140) -ne 0x4140){throw 'Expected CFG, ASLR and DEP flags'}
    if([BitConverter]::ToUInt64($data,$opt+144) -ne 0){throw 'Use a separate release process for signed packages'}
    $ascii=[Text.Encoding]::ASCII.GetString($data)
    $wide=[Text.Encoding]::Unicode.GetString($data)
    foreach($term in @('ui-harness','fixture-red','fixture-green','QA-PRIVATE','MatchCheck.Test.','MC-TEST','Probe.exe','RUT.exe','AIO.exe','MATCHCHECK_QA','DEMO FICTITIOUS','qa-screens','DEMO   /','\Users\','cmd.exe','powershell.exe')){
        if($ascii.Contains($term) -or $wide.Contains($term)){throw "Unexpected release string $term"}
    }
    foreach($term in @('level="asInvoker"','uiAccess="false"','PerMonitorV2','WZ-02','CS2-02','OW-02','INTERNAL TEST ONLY')){
        if(!$ascii.Contains($term)){throw "Missing build property $term"}
    }
    foreach($row in $catalogRows){
        if(!$ascii.Contains($row.Groups[1].Value)){throw 'Defender catalog entry missing from compiled build'}
    }
    if(!$ascii.Contains($catalogLines[0]) -or !$ascii.Contains('MS-2026-12-28')){throw 'Unversioned Defender data'}
    $readme=Get-Content -Raw -LiteralPath resources/player-guide.txt
    if(!$readme.StartsWith("MATCHCHECK $version ") -or $readme -notmatch 'INTERNAL TEST ONLY'){throw 'Stale package instructions'}
    $readme=$readme.TrimEnd()+"`n`n"+(Get-MatchCheckComponentNotices)
    $notice=[Text.Encoding]::UTF8.GetBytes(($readme.TrimEnd() -replace '\r?\n',([Environment]::NewLine))+[Environment]::NewLine)
    $null=New-Item -ItemType Directory -Path dist -Force
    if((Get-Item -LiteralPath dist).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use a regular dist folder'}
    $name="MatchCheck-$version-win64-INTERNAL-TEST"
    $contents=[ordered]@{'MatchCheck.exe'=$data;'README.txt'=$notice}
    Write-MatchCheckArchive $name $contents
    Write-Output "MatchCheck.exe   $($data.Length) bytes   SHA256 $(Get-MatchCheckBytesHash $data)"

    if($IncludeSources){
        & (Join-Path $PSScriptRoot 'preview.ps1')
        $reviewOnly=[ordered]@{}
        foreach($piece in 'docs/Evidence-Lab.html','docs/Referee.html','dist/MatchCheck-Preview.html','docs/Review-Start.txt'){
            $reviewOnly[[IO.Path]::GetFileName($piece)]=[IO.File]::ReadAllBytes((Join-Path $Root $piece))
        }
        Write-MatchCheckArchive "MatchCheck-$version-Offline-Review" $reviewOnly
        $sources=[ordered]@{}
        # Never recurse into folders that could contain a saved report.
        foreach($item in ($paths | Sort-Object -Unique)){
            $file=Get-Item -Force -LiteralPath $item
            if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Refusing linked source file'}
            $sources["MatchCheck/$item"]=[IO.File]::ReadAllBytes($file.FullName)
        }
        Write-MatchCheckArchive "MatchCheck-$version-Developer-Kit" $sources
    }
} finally {Pop-Location}
