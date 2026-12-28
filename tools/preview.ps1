# Build an offline preview from the actual inert Win32 renders. No JavaScript.
[CmdletBinding()]
param([switch]$RefreshSource)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'artifacts.ps1')
$pages=@(
    @('self-test','Private self-test','This is the first screen. On your own PC there is no referee code to enter. The Windows app checks three settings after you agree. This walkthrough uses pictures only.'),
    @('self-result','Read the result','All three settings were confirmed in this example. The result stays in the app. It says nothing about the rest of the computer or the way a match was played.'),
    @('setup','Referee checks','For an authorized review, select Referee checks. Enter the six characters the referee reads aloud. A code connects the result to this call. It is never a sign-in code.'),
    @('games','Choose a game','Warzone is the default. Choosing another game clears the session code, scope and consent.'),
    @('match','Pick match evidence','Set the agreed UTC interval. Select only the existing logs the player consents to check. Missing sources carry no suspicion.'),
    @('green','Green · Setup only','Only the three Windows settings passed. A green setup result says nothing about play or the contents of the PC.'),
    @('incomplete','Yellow · Incomplete','The selected sources could not cover the match. Missing history is a gap in evidence and has no weight against the player.'),
    @('review','Yellow · Review','Here the selected file has a recorded thread link. A separate Defender alert can concern another game. Check allowed utilities and footage.'),
    @('red','Red · Security alert','This synthetic file matches a historical malware fingerprint. Leave the file closed and seek security support. No color proves cheating.'),
    @('policy-only','Without Sysmon','Windows recorded an audit for the selected file. This says nothing about use during play. A local policy record cannot establish full coverage.'),
    @('second','Second PC','With separate permission, run on the other PC with the same time window, game and code. No remote access or network discovery.'),
    @('compare','Compare reports','Keep sharing off. Select only a report the owner agreed to share. The original file on the other PC stays there.'),
    @('paired','Two PC results','Check both live IDs. A shared Defender category does not establish a common file or a connection between the computers.'),
    @('system-review','Without status colors','Distinct symbols and plain language keep the result understandable in grayscale and when Windows supplies its own colors.')
)
$inputs=$labels=$panels=$styles=''
$embedded=[ordered]@{}
for($i=0;$i -lt $pages.Count;$i++){
    $key,$label,$caption=$pages[$i]
    $png=[IO.File]::ReadAllBytes((Join-Path $root "docs/$key.png"))
    $embedded[$key+'.png']=[Convert]::ToBase64String($png)
    $checked=if($key -eq 'self-test'){'checked'}else{''}
    $n=($i+1).ToString('00')
    $inputs+='<input type="radio" name="view" id="s'+$i+'" aria-controls="p'+$i+'" '+$checked+'>'+"`n"
    $labels+='<label for="s'+$i+'"><span>'+$n+'</span>'+$label+'</label>'+"`n"
    $panels+='<figure id="p'+$i+'"><div class="shot"><img alt="Synthetic MatchCheck screen. '+$label+'" width="880" height="626" src="'+$key+'.png"></div><figcaption><strong>'+$label+'</strong> '+$caption+'</figcaption></figure>'+"`n"
    $styles+='#s'+$i+':checked~section #p'+$i+'{display:block}#s'+$i+':checked~nav label[for=s'+$i+']{background:#0a6355;color:white}#s'+$i+':focus-visible~nav label[for=s'+$i+']{outline:3px solid #3184df;outline-offset:2px}'+"`n"
}
$html=@'
<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' file:; style-src 'sha256-__stylePin__'; base-uri 'none'; form-action 'none'">
<title>MatchCheck · Screen walkthrough</title>
<style>
*{box-sizing:border-box}
body{margin:0;color:#163831;background:#edf2ef;font:16px/1.45 'Segoe UI',system-ui,sans-serif}
header,main{width:min(calc(100% - 48px),1200px);margin:auto}
header{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:18px 0}
h1{margin:0;font-size:23px;line-height:1.2;letter-spacing:-.7px}
h1 span{font-weight:400;color:#536b66}
.tag{font:600 12px/1.3 'Segoe UI',sans-serif;letter-spacing:1px;color:#77531a;background:#fff5d6;padding:7px 12px;border-radius:6px}
main{position:relative;display:grid;grid-template-columns:minmax(241px,1fr) minmax(0,880px);gap:clamp(15px,2vw,34px);align-items:start;padding-bottom:24px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:1px;color:#4a665f;margin:4px 0 12px}
nav{display:grid;gap:4px;min-width:0}
input{position:absolute;top:0;inline-size:1px;block-size:1px;opacity:0}
label{display:flex;align-items:center;gap:13px;min-height:37px;cursor:pointer;padding:5px 12px;border-radius:8px;font-size:15px;font-weight:600}
label span{font:14px Consolas,monospace;opacity:.83}
label:hover{background:#deeae5}
.note{color:#465f59;font-size:14px;border-top:1px solid #c6d6d0;padding:16px 2px 0;margin-top:8px}
.note strong{display:block;color:#163831;margin-bottom:6px}
figure{display:none;margin:0}
.shot{box-shadow:0 7px 28px #10372a1a,0 0 0 1px #cedad5;overflow:hidden;border-radius:10px;background:#fff}
img{display:block;max-width:100%;height:auto}
figcaption{margin:17px 3px 0 3px;color:#3a5850;min-height:66px}
figcaption strong{color:#113e32;display:block;margin-bottom:3px}
@media(max-width:860px){
 header,main{width:calc(100% - 28px)}main{display:flex;flex-direction:column}
 header{flex-wrap:wrap;padding:12px 0}h1{font-size:20px}
 nav{grid-template-columns:1fr 1fr;gap:4px;width:100%}label{gap:7px;padding:6px 7px;min-height:38px;font-size:13px;background:#f8faf9}
 nav h2{display:none}.note{grid-column:1/-1;font-size:13px;margin:5px 0 0;padding:7px 0 0}
 .note strong{display:inline}figcaption{font-size:15px}
 img{width:100%}section{width:100%}}
@media(forced-colors:active){input:focus-visible~nav{outline:1px solid CanvasText}label{border:1px solid ButtonText}}
__styles__
</style>
<header><h1>MatchCheck <span>/ Screen walkthrough</span></h1><div class="tag">SYNTHETIC DATA &nbsp; · &nbsp; NO PC SCAN</div></header>
<main>
__inputs__
<nav aria-label="Sample screens"><h2>Explore the Windows app</h2>__labels__
<p class="note"><strong>Preview only.</strong> Choose a screen or use the arrow keys. The images show fictional data. Buttons inside them are illustrations.</p>
</nav>
<section aria-live="polite" aria-label="Test screen">__panels__</section>
</main>
</html>
'@
$html=$html.Replace('__styles__',$styles).Replace('__inputs__',$inputs).Replace('__labels__',$labels).Replace('__panels__',$panels)
$html=$html.Replace("`r`n","`n")
$sheet=[regex]::Match($html,'(?s)<style>(.*?)</style>').Groups[1].Value
if(!$sheet){throw 'Missing walkthrough styles'}
$pin=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sheet))
$html=$html.Replace('__stylePin__',[Convert]::ToBase64String($pin))
$source=Join-Path $root 'docs/Walkthrough.html'
if($RefreshSource){
    Write-MatchCheckOutput -Path $source -Bytes ([Text.Encoding]::UTF8.GetBytes($html))
} elseif(!(Test-Path -LiteralPath $source) -or [IO.File]::ReadAllText($source).Replace("`r`n","`n") -cne $html){
    throw 'Preview template changed. Review changes and run ./tools/preview.ps1 -RefreshSource.'
}
# The ZIP copy is completely standalone. It does not request even local images.
$html=$html.Replace("img-src 'self' file:;",'img-src data:;')
foreach($name in $embedded.Keys){
    $html=$html.Replace(('src="'+$name+'"'),('src="data:image/png;base64,'+$embedded[$name]+'"'))
}
$folder=Join-Path $root 'dist'
$null=New-Item -ItemType Directory -Path $folder -Force
Write-MatchCheckOutput -Path (Join-Path $folder 'MatchCheck-Preview.html') -Bytes ([Text.Encoding]::UTF8.GetBytes($html))
