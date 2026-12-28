# MatchCheck 0.3 evidence catalog

Reviewed 28 December 2026 UTC. These offline tables have different meanings. They are not a list of current Warzone cheat binaries.

## MS-2026-12-28 · 14 exact Windows alert names

The following links are individual Microsoft Security Intelligence records. Dates are the publication dates of the named entries, not the date of any event or a claim about prevalence. The reviewed, ordered list lives in [catalog.rs](../src/catalog.rs). A different spelling, a filename, or a match to part of a label does not qualify.

| ID | Exact Defender threat name | Published |
|---|---|---|
| MS-01 | [PUA:Win32/GameCheat](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=PUA%3AWin32%2FGameCheat) | 2023-08-21 |
| MS-02 | [PUA:Win32/GameHack](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=PUA%3AWin32%2FGameHack) | 2018-03-14 |
| MS-03 | [PUA:Win64/GameHack](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=PUA%3AWin64%2FGameHack) | 2023-08-28 |
| MS-04 | [HackTool:Win32/GameHack](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin32%2FGameHack) | 2016-06-23 |
| MS-05 | [HackTool:Win64/GameHack](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin64%2FGameHack) | 2019-02-02 |
| MS-06 | [HackTool:Win32/GameHack!MSR](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin32%2FGameHack%21MSR) | 2019-09-23 |
| MS-07 | [Trojan:Win32/GameHack](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Trojan%3AWin32%2FGameHack) | 2017-10-04 |
| MS-08 | [HackTool:Win32/GameHack!MTB](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin32%2FGameHack%21MTB) | 2019-11-13 |
| MS-09 | [Trojan:Win64/GameHack!MSR](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Trojan%3AWin64%2FGameHack%21MSR&ThreatID=2147901153) | 2024-02-14 |
| MS-10 | [Trojan:Win64/GameHack!MTB](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Trojan%3AWin64%2FGameHack%21MTB&ThreatID=2147903559) | 2024-02-26 |
| MS-11 | [HackTool:Win32/GameHack!AMTB](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin32%2FGameHack%21AMTB) | 2025-05-20 |
| MS-12 | [Trojan:Win32/Gamehack!atmn](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Trojan%3AWin32%2FGamehack%21atmn&ThreatID=2147983768) | 2026-12-08 |
| MS-13 | [HackTool:Win64/GameHack!AMTB](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin64%2FGameHack%21AMTB&ThreatID=2147983921) | 2026-12-09 |
| MS-14 | [HackTool:Win32/Gamehack!atmn](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool%3AWin32%2FGamehack%21atmn&ThreatID=2147985007) | 2026-12-22 |

A distinct, in-window [Defender 1116 detection](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) is a **yellow security lead**. Windows may have flagged a download, archive or software for another game. A matching 1117 action can include Allow. A prior remediation, an off-window detection or a 1117 alone never becomes a new detection here. Reported times describe event creation. No detection ID, file path or account is exported. MatchCheck never triggers an antivirus scan.

## One Windows driver rule

The optional Defender scope also checks [Microsoft's vulnerable signed driver rule](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference#block-abuse-of-exploited-vulnerable-signed-drivers), ID `56a863a9-875e-4185-98a7-b882c64b5ce5`. The only accepted ID spellings are uppercase or lowercase with or without surrounding braces. [Defender 1121 and 1122](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events) are block-mode and audit-mode records respectively. A 1121 is a yellow security review. A 1122 is context. Microsoft [distinguishes an intercepted write from loading a driver already on disk](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules). The report counts records, not distinct drivers. The rule may be absent or inactive. Its absence creates no suspicion.

This rule is independent from a Sysmon driver-load event or any game. MatchCheck never joins a Defender alert to a selected file based only on timing. [Windows Kernel DMA Protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt) covers particular external DMA scenarios. The referee page can record a voluntary reading. It cannot establish or exclude cheating.

## AC-001 through AC-061 · historical file safety

These are the [61 SHA-256 values](../resources/activision-2021.sha256) from [Activision Research, March 2021, pp. 11–18](https://www.activision.com/cdn/research/cheating_cheaters_final.pdf#page=11). They describe malicious droppers associated with cheat distribution. A red warning means a precise historical security match. The first red result requires checking the original reference and seeking security help. It cannot justify a competition sanction by itself.

## What a tournament organizer can check

[Team RICOCHET's September 2026 overview](https://www.callofduty.com/blog/2026/09/ricochet-taking-on-the-cheating-ecosystem) lists several classes of cheats. The public material reviewed does not identify a dependable current RUT or AIO binary by digest. Use the [publisher's enforcement policy](https://support.activision.com/articles/call-of-duty-security-and-enforcement-policy) and the event rules that applied on the match date.

| Concern | Evidence to review | What remains unresolved |
|---|---|---|
| Unlock tools or panels described as RUT or AIO | Review the specific disputed item, date, permitted acquisition paths and official event or publisher decision. With permission, compare one known file to recorded starts and loaded modules. | Abbreviations and filenames have innocent uses. Local records cannot verify account entitlements or the feature used. |
| Third-party processes, overlays or a suspected game modification | Compare [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) process, load, thread and image events by time and process GUID. Review allowed overlays, accessibility, capture and security tools. | Opening a handle proves no read or write. Legitimate software can also load modules or create threads. |
| Aim, recoil, visibility, radar or rage cheats | Use original gameplay, audio, observer view and repeated comparable moments. Document pings, spectator lag and other explanations. | No publisher telemetry, input stream, frame analysis or hidden-memory inspection. |
| External input devices or scripts | Compare permitted controller and accessibility arrangements to the actual rule. Review the visible input route only with permission. | A device's presence or a smooth clip cannot establish automated input. |
| Second-PC assistance, capture, computer vision or DMA | Compare separate voluntary reports for the same map and review the input/display path and time-aligned footage. | A streaming computer is ordinary. No network discovery, hardware inventory, physical attestation or remote access. Unobserved aids remain possible. |
| Spoofed identity, obfuscation or missing logs | Record what was actually available. Refer account identity and game integrity questions to the publisher. | A renamed file can still have the same hash. A different build, an omitted record or a compromised client can evade this limited comparison. |

## Update discipline

Add a new reference only after a first-party publication confirms the exact type, dates and meaning. Record the link, test the exact value and near misses, review benign explanations and update the profile and receipt version if their meaning changes. Never obtain cheat software for a test. Keep review leads separate from security warnings and publish a signed release only after compatibility and privacy validation.
