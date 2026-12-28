# QA only. Prepare a local Windows Sandbox configuration. Never starts it,
# installs anything, enables optional features or runs any check.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$binary=Get-Item -LiteralPath (Join-Path $root 'target/player/release/matchcheck.exe')
if($binary.VersionInfo.FileDescription -ne 'MatchCheck - INTERNAL TEST ONLY'){throw 'Expected a packaged internal build'}
$version=([version]$binary.VersionInfo.ProductVersion).ToString(3)
$package=Get-Item -LiteralPath (Join-Path $root "dist/MatchCheck-$version-win64-INTERNAL-TEST.zip")
$pin=Get-Item -LiteralPath ($package.FullName+'.sha256')
if(($binary.Attributes -bor $package.Attributes -bor $pin.Attributes) -band [IO.FileAttributes]::ReparsePoint){throw 'No redirected inputs'}
$expected=(Get-Content -Raw -LiteralPath $pin.FullName).Split(' ')[0]
if($expected -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $package.FullName).Hash -ne $expected){throw 'ZIP mismatch'}
$archive=[IO.Compression.ZipFile]::OpenRead($package.FullName)
try{
    if($archive.Entries.Count -ne 2 -or !$archive.GetEntry('MatchCheck.exe') -or !$archive.GetEntry('README.txt')){throw 'Unexpected archive'}
    $entry=$archive.GetEntry('MatchCheck.exe')
    if($entry.Length -ne $binary.Length){throw 'Unexpected player size'}
    $stream=$entry.Open()
    try{$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))}finally{$stream.Dispose()}
    if($hash -ne (Get-FileHash -LiteralPath $binary.FullName).Hash){throw 'Unexpected EXE digest'}
}finally{$archive.Dispose()}
$target=Get-Item -LiteralPath (Join-Path $root 'target')
if($target.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use an ordinary local folder'}
$local=Join-Path $target.FullName ('offline-lab-'+[guid]::NewGuid().ToString('N'))
if($local.Contains('%') -or $local -notmatch '^[a-zA-Z]:\\'){throw 'Use a regular absolute local path'}
$folder=Join-Path $local 'read-only'
$null=New-Item -Path $local -ItemType Directory
$null=New-Item -Path $folder -ItemType Directory
foreach($item in $package,$pin){
    $dest=Join-Path $folder $item.Name
    [IO.File]::Copy($item.FullName,$dest,$false)
    if((Get-FileHash -LiteralPath $dest).Hash -ne (Get-FileHash -LiteralPath $item.FullName).Hash){throw 'Staged file mismatch'}
}
$safe=[Security.SecurityElement]::Escape($folder)
$template=@"
<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$safe</HostFolder>
      <SandboxFolder>C:\MatchCheckReadOnly</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
"@
$wsb=Join-Path $local 'MatchCheck-Offline.wsb'
[IO.File]::WriteAllText($wsb,$template,[Text.UTF8Encoding]::new($false))
$xml=([xml](Get-Content -Raw -LiteralPath $wsb)).Configuration
if($xml.MappedFolders.MappedFolder.HostFolder -cne $folder -or $xml.MappedFolders.MappedFolder.ReadOnly -ne 'true' -or $xml.Networking -ne 'Disable' -or $xml.ClipboardRedirection -ne 'Disable' -or $xml.SelectNodes('//LogonCommand').Count -gt 0){throw 'Unsafe lab configuration'}
if((Get-ChildItem -LiteralPath $folder -Force | Measure-Object).Count -ne 2){throw 'Unexpected lab files'}
Write-Output 'PASS  Local configuration parsed. One read-only folder with two verified files. No startup command.'
Write-Output 'No sandbox was started. This WSB file contains a local path. Keep it on the build computer.'
Write-Output $wsb
