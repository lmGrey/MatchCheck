# Check the exact sources eligible for the developer ZIP or Git commit.
# This is an accidental disclosure check. Manual review is still required.
[CmdletBinding()]
param([switch]$CheckIndex, [switch]$PassThru)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$manifest=Get-Item -Force -LiteralPath (Join-Path $PSScriptRoot 'public-files.txt')
if($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked public file list'}
$paths=@(Get-Content -Encoding utf8 -LiteralPath $manifest.FullName)
if(!$paths.Count -or $paths.Count -ne ($paths | Sort-Object -Unique).Count){throw 'Empty or duplicate public file list'}
$approved=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$utf8=[Text.UTF8Encoding]::new($false,$true)
$docs=@{}
function Test-MatchCheckPagePolicy([string]$Name,[string]$Body){
    # Browser parsing normalizes newlines before matching an inline digest.
    $page=$Body.Replace("`r`n","`n").Replace("`r","`n")
    $header=[regex]::Matches($page,'<meta http-equiv="Content-Security-Policy" content="([^"]+)">')
    if($header.Count -ne 1){throw "Missing or duplicate policy in $Name"}
    $policy=$header[0].Groups[1].Value
    $directives=$policy.Split(';',[StringSplitOptions]::TrimEntries)
    $expected=@("default-src 'none'","base-uri 'none'","form-action 'none'")
    if($Name -ceq 'docs/Walkthrough.html'){$expected+="img-src 'self' file:"}
    if($Name -ceq 'docs/Referee.html'){$expected+="object-src 'none'"}
    foreach($tag in 'style','script'){
        $blocks=[regex]::Matches($page,"(?s)<$tag>(.*?)</$tag>")
        $wanted=[int]($tag -eq 'style' -or $Name -ceq 'docs/Referee.html')
        if($blocks.Count -ne $wanted -or [regex]::Matches($page,"(?i)<$tag\b").Count -ne $wanted){
            throw "Unexpected $tag block in $Name"
        }
        if($wanted){
            $digest=[Security.Cryptography.SHA256]::HashData($utf8.GetBytes($blocks[0].Groups[1].Value))
            $expected+="$tag-src 'sha256-$([Convert]::ToBase64String($digest))'"
        }
    }
    if(Compare-Object $expected $directives -CaseSensitive){
        throw "Review $Name before updating the offline content policy or its SHA-256 digests."
    }
}
foreach($name in $paths){
    $allowed=$name -cmatch '^(?:\.cargo/config\.toml|\.gitignore|\.gitattributes|Cargo\.toml|Cargo\.lock|rust-toolchain\.toml|build\.rs|README\.md|SECURITY\.md|(?:docs|tests|tools|examples|resources|src)/(?:[\w-]+/)*[\w-][\w.-]*\.(?:md|rs|rc|txt|sha256|html|svg|png|mjs|ps1|manifest))$'
    if(!$allowed -or $name -match '(^|/)MatchCheck-.*\.txt$'){throw "Unexpected public path $name"}
    if($name -match '\.txt$' -and $name -cnotin @('tools/public-files.txt','docs/demo-report.txt','docs/Review-Start.txt','resources/player-guide.txt')){throw "Review text export $name"}
    $item=$root
    foreach($segment in $name.Split('/')){
        $item=Join-Path $item $segment
        $entry=Get-Item -Force -LiteralPath $item
        if($entry.Name -cne $segment -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Unexpected spelling or link in $name"}
    }
    if($entry.PSIsContainer -or $entry.Length -gt 2MB){throw "Unexpected file type or size for $name"}
    $null=$approved.Add($name)
    if($name.EndsWith('.png')){
        $data=[IO.File]::ReadAllBytes($item)
        if([Convert]::ToHexString($data,0,8) -ne '89504E470D0A1A0A'){throw "Expected a PNG in $name"}
        # Only allow image, palette, color and density chunks. No text, EXIF or trailing data.
        $pos=8
        $end=$false
        while($pos+12 -le $data.Length){
            $n=[Convert]::ToUInt32([Convert]::ToHexString($data,$pos,4),16)
            $type=[Text.Encoding]::ASCII.GetString($data,$pos+4,4)
            if($type -cnotin @('IHDR','PLTE','IDAT','IEND','tRNS','sRGB','cHRM','gAMA','pHYs','sBIT')){throw "Unexpected PNG chunk $type in $name"}
            $pos+=12L+$n
            if($type -ceq 'IEND'){$end=$true;break}
        }
        if(!$end -or $pos -ne $data.Length){throw "Unexpected PNG length in $name"}
        continue
    }
    $body=[IO.File]::ReadAllText($item,$utf8)
    if($name.EndsWith('.html')){Test-MatchCheckPagePolicy $name $body}
    if($body -match '[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]'){throw "Unexpected direction control in $name"}
    if($body -match '(?i)https?://[^/\s@]+:[^/\s@]+@|\bsk-[a-zA-Z0-9_-]{32,}|\b(?:xox[baprs]-|glpat-)[a-zA-Z0-9_-]{16,}|-----BEGIN (?:DSA |ENCRYPTED )?PRIVATE KEY-----'){throw "Review possible secret in $name"}
    if($body.Contains([char]0) -or $body -match '(?i)[a-z]:[\\/]Users[\\/][^\\/\s]+[\\/]|[/]home[/][^/\s]+/|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{25,}|(?:AKIA|ASIA)[A-Z0-9]{16}'){throw "Check for local data or a credential in $name"}
    if($name -ceq 'docs/demo-report.txt'){
        if(!$body.StartsWith('MatchCheck ') -or !$body.Contains('DEMO FICTITIOUS DATA ONLY') -or $body -cnotmatch '(?s)\A(.*\r\n)SHA256 ([0-9a-f]{64})\r\n\z'){throw 'Unexpected demo format'}
        $actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($Matches[1])))
        if($actual -ne $Matches[2]){throw 'Demo checksum mismatch. Preserve the original CRLF bytes.'}
    }elseif($body -cmatch '(?m)^MC2 [A-Z0-9]{6} '){throw "Unexpected receipt in $name"}
    if($name.EndsWith('.md')){$docs[$name]=$body}
}
$links=0
foreach($source in $docs.Keys){
    foreach($match in [regex]::Matches($docs[$source],'\]\((?!https?://|#)([^)#]+)(?:#[^)]*)?\)')){
        $relative=[Uri]::UnescapeDataString($match.Groups[1].Value)
        $folder=[IO.Path]::GetDirectoryName((Join-Path $root $source))
        $target=[IO.Path]::GetRelativePath($root,[IO.Path]::GetFullPath($relative,$folder)).Replace('\','/')
        if(!$approved.Contains($target)){throw "Private or broken link to $relative in $source"}
        $links++
    }
}
if($CheckIndex){
    $tracked=@(git -C $root ls-files --cached)
    if($LASTEXITCODE -ne 0 -or (Compare-Object $paths $tracked -CaseSensitive)){throw 'The Git index differs from the reviewed file list'}
    git -C $root diff --quiet --
    if($LASTEXITCODE -ne 0){throw 'The working files differ from the staged sources'}
}
if($PassThru){$paths}else{Write-Output "Public file checks passed for $($paths.Count) files and $links Markdown links."}
