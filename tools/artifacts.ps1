# Development builds only. Write to a fresh file alongside the destination.
# Publishing by rename avoids rewriting another name of a hard-linked file.
function Write-MatchCheckOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][byte[]]$Bytes
    )
    $destination=[IO.Path]::GetFullPath($Path)
    $directory=[IO.Path]::GetDirectoryName($destination)
    $folder=Get-Item -LiteralPath $directory -Force -ErrorAction Stop
    if(!$folder.PSIsContainer -or $folder.Attributes -band [IO.FileAttributes]::ReparsePoint){
        throw 'Use a regular local output folder'
    }
    $target=Get-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
    if($target -and ($target.PSIsContainer -or $target.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Refusing a redirected output'
    }
    $scratch=Join-Path $directory ([IO.Path]::GetRandomFileName())
    $handle=[IO.File]::Open($scratch,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $published=$false
    try {
        try {
            $handle.Write($Bytes,0,$Bytes.Length)
            $handle.Flush($true)
        } finally {$handle.Dispose()}
        [IO.File]::Move($scratch,$destination,$true)
        $published=$true
    } finally {
        if(!$published){[IO.File]::Delete($scratch)}
    }
}
