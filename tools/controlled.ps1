# Windows 11 x64 PowerShell 7. Dedicated synthetic runner only, never the player EXE.
[CmdletBinding()]
param([switch]$SkipBuild)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
$stage=$null
$owned=$false
try {
    if(!$SkipBuild) {
        cargo build --locked --offline --features ui-harness --example controlled --target-dir target/qa
        if($LASTEXITCODE -ne 0){ throw 'Build of test runner failed' }
    }
    $source=(Get-Item -LiteralPath 'target/qa/debug/examples/controlled.exe').FullName
    $nonce=[guid]::NewGuid().ToString('N')
    $id=& $source --sid $nonce
    if($LASTEXITCODE -ne 0 -or $id -notmatch '^S-1-15-2-(?:\d+-){6}\d+$'){throw 'Expected a fresh AppContainer SID'}
    $sid=[Security.Principal.SecurityIdentifier]::new($id)
    $base=[IO.Path]::GetFullPath((Join-Path $root 'target'))
    if((Get-Item -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Expected a plain local target directory'}
    $stage=[IO.Path]::GetFullPath((Join-Path $base "controlled-$nonce"))
    if([IO.Path]::GetDirectoryName($stage) -ne $base -or (Test-Path -LiteralPath $stage)){throw 'Test staging path refused'}
    $null=New-Item -ItemType Directory -Path $stage
    $owned=$true
    $image=Join-Path $stage 'Probe.exe'
    $public=Join-Path $stage 'public.txt'
    $private=Join-Path $stage 'private.txt'
    [IO.File]::Copy($source,$image,$false)
    [IO.File]::WriteAllText($public,'MC-TEST')
    [IO.File]::WriteAllText($private,'INERT-CANARY')
    # New, explicit, non-inheriting read/execute permissions on exactly these
    # three new test objects. No desktop, profile or production ACL is changed.
    foreach($p in $stage,$image,$public){
        $acl=Get-Acl -LiteralPath $p
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'ReadAndExecute','Allow'))
        Set-Acl -LiteralPath $p -AclObject $acl
    }
    $acl=Get-Acl -LiteralPath $private
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'Read','Deny'))
    Set-Acl -LiteralPath $private -AclObject $acl
    if((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $image).Hash){throw 'Wrong test executable'}
    & $image --run $nonce
    if($LASTEXITCODE -ne 0){ throw "Controlled test failed ($LASTEXITCODE)" }
    if([IO.File]::ReadAllText($public) -ne 'MC-TEST' -or [IO.File]::ReadAllText($private) -ne 'INERT-CANARY'){throw 'Canary changed'}
    Write-Output 'PASS  Test-only files unchanged. Temporary test profile removed. No live evidence.'
} finally {
    if($owned -and $stage -eq [IO.Path]::Combine($base,"controlled-$nonce") -and
        !((Get-Item -LiteralPath $stage).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach($name in 'Probe.exe','public.txt','private.txt'){[IO.File]::Delete([IO.Path]::Combine($stage,$name))}
        [IO.Directory]::Delete($stage,$false)
    }
    Pop-Location
}
