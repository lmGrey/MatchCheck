# Reference and rule register

Reviewed 28 December 2026 UTC for MatchCheck 0.3.0. These are engineering defaults for an internal test. No publisher or event has endorsed this program. The app never visits these links. Check the applicable event agreement first.

## Profiles and scope

All three profiles are compiled into [checks.rs](../src/checks.rs). Their validity period is 28 December 2026 00:00 through 28 December 2027 00:00 UTC, end excluded. This is a project review deadline, independent of any league season. A clock outside the period prevents a new check and invalidates imports. No downloadable profiles, arbitrary search paths or command interpreters are supported.

| ID | Selected Windows log name filter | Evidence for the name and operational boundary |
|---|---|---|
| WZ-02 | Call of Duty HQ, `cod.exe` | [Steam launch configuration](https://steamdb.info/app/1938090/config/) and [published file list](https://steamdb.info/patchnotes/26884249/). The launcher and game may differ. This filter cannot establish which Call of Duty mode was played. |
| CS2-02 | Counter-Strike 2, `cs2.exe` | [Steam launch configuration](https://steamdb.info/app/730/config/) and [Steam Trusted Mode](https://help.steampowered.com/en/faqs/view/09A0-4879-4353-EF95). No interaction with the running game or VAC. |
| OW-02 | Overwatch, `Overwatch.exe` | [Steam launch configuration](https://steamdb.info/app/2357570/config/) and [Blizzard's Defense Matrix](https://overwatch.blizzard.com/en-us/news/24173281/). No client or publisher telemetry integration. |

SteamDB is independent metadata. The launch names are leads on Windows. They do not authenticate a binary, edition, lobby, account or build. Other storefronts and future versions need verification. The conservative pause list includes all three names, related Call of Duty names and a launcher. A similarly named unrelated program can halt a run. A renamed or very short-lived process can escape a snapshot. The player must keep the games closed. No process handle is opened to any game.

[Activision's security requirements and wizard](https://support.activision.com/en/articles/trusted-platform-module-and-secure-boot), [RICOCHET lifecycle](https://www.callofduty.com/en/warzone/ricochet), [security policy](https://support.activision.com/articles/call-of-duty-security-and-enforcement-policy), [terms](https://www.activision.com/legal/terms-of-use) and [reporting process](https://support.activision.com/warzone-2/articles/reporting-a-player-in-warzone-2) inform the Warzone workflow. A closed game's inactive driver is expected and receives no finding. A party warning cannot identify an individual PC. Use the organizer's rules and official process. The [World Series of Warzone rulebook](https://www.callofduty.com/content/dam/atvi/callofduty/esports-new/world-series-of-warzone/CODWRS-Rules-2026.pdf) is an event example only.

## Private self-test

Self-test uses the three local setup observations with the same consent and game-closed guard. It bypasses the referee workflow and displays a private result without a report ID or an export option. It requires no installed game. A referee setup check uses those same observations with a session code and an optional report.

## Match and second-PC scope

The [current reference catalog](CATALOG.md) lists publication dates, individual Microsoft links and the review path for each class of concern. The three December 2026 entries have publication dates of December 8, 9 and 22. None is a confirmed current Warzone cheat fingerprint. The acronyms in the original request do not enter any production signature rule.

Both timed modes use the same maximum interval, four hours ending in the previous seven days. Match review includes the Windows baseline and the chosen local logs. Second PC excludes the setup baseline, game activity and Code Integrity. For Sysmon, Second PC requests just ID 1 with a process GUID and hashes after the minimal header. It never looks for a game association in those records. Both owners independently select their options. A referee can compare reports from either the original match result or a separately validated import.

Pairing checks the original version, case code, game, role, canonical body, exact interval, age, clock-change flag and local run starts no more than 900 seconds apart. The 15-minute bound is a project convenience for a live call. No clock authority, distinct hardware or connection is verified. A shared category or AC ID can be shown for complete observations. A shared category cannot identify a common file, and a shared fingerprint cannot establish transfer. Each local color stays independent.

## What triggers a result

| Observation | Result and limits |
|---|---|
| Setup reports UEFI, TPM 2.0 and Secure Boot enabled | Green for local setup only. This same baseline is used for all three titles. CS2 and Overwatch have no game-specific eligibility rules encoded. |
| Legacy boot, older or absent TPM, Secure Boot off | Yellow review of configuration. May reflect supported hardware, boot settings or event requirements. Never a cheat indication. |
| Selected file has a verified embedded or catalog signature, no exact AC entry and no gap | Green for that file check only. The program has no trusted game-build comparison. |
| File signature unresolved offline, unavailable source, denied permission, quota, clock inconsistency or unknown continuity | Yellow incomplete when no specific review item takes precedence. The app gives no match-wide green. |
| Unsigned, invalid or untrusted signature, linked remote thread, image-change alert, relevant Code Integrity block, named Defender alert or blocked vulnerable-driver write | Yellow review. A benign utility, security product or unrelated activity can explain a record. No numerical suspicion score. |
| AC-001 through AC-061 | Red security alert for exact byte identity or a supported local process-start entry with a matching recorded whole-file SHA-256, valid process GUID and log time inside the selected interval. A problem with that evidence or a clock shift downgrades the alert. A gap in a separate source stays visible. This rule makes no claim of match use. |
| Declined, aborted, running, invalid profile, uncertain game state or stopped worker | No verdict. A completed partial run and an aborted run are different outcomes. |

**AC reference.** [Activision Research, *Cheating Cheaters*, March 2021, pp. 11–18](https://www.activision.com/cdn/research/cheating_cheaters_final.pdf#page=11) publishes historical dropper-tool and associated dropper indicators. The [bundled text](../resources/activision-2021.sha256) includes only typed SHA-256 values in first-occurrence order. The 63 entries reduce to 61 distinct references. Page 11 repeats AC-002 and page 18 repeats AC-040. The later payload tables and sample links are excluded. No sample was acquired, run or reverse engineered.

| PDF page | IDs added |
|---|---|
| 11 | AC-001 to 002 |
| 12 | AC-003 to 011 |
| 13 | AC-012 to 020 |
| 14 | AC-021 to 029 |
| 15 | AC-030 to 038 |
| 16 | AC-039 to 047 |
| 17 | AC-048 to 056 |
| 18 | AC-057 to 061 |

Tests and packaging pin the SHA-256 of the lowercase ASCII lines, single LF between rows and no final newline, to `a7517fbfcd0940c070abfb3735686d1424c0f7606736f2816f152e8c458af7a9`. This guards against accidental changes in the workspace. It cannot authenticate an untrusted replacement of the whole distribution.

**Disabled in the executable.** No tournament execution rule, current commercial cheat reference, official game-file baseline, raw replay classifier, external hardware test or account verification. Synthetic tests demonstrate the stronger evidence needed for a rule about running a specific program. Promotion requires an applicable event clause, independently authorized references, exact version and launcher scope, semantics, bounded timing uncertainty, benign controls, human review and a new release. No paste-in hash can create a tournament finding.

## Windows evidence contract

* [GetFirmwareType](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfirmwaretype), [TPM Base Services](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo) and the [Windows-reported Secure Boot value](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/b0ea1e01-f036-4a87-9b8d-bae338e56086) are local observations. Secure Boot uses the documented `UEFISecureBootEnabled` DWORD in the Windows SecureBoot state key. An unreadable value is missing. The app reads no TPM keys.
* [Process snapshots](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot) limit the guard to names. It discards unrelated entries without recording them. [Windows process attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) limit handle inheritance and assign a [job](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) before a worker starts.
* [Windows event projection](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events) limits fields. [TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element) is log-write time. UTC timestamps are truncated to seconds. A delayed write or a game launched before the window can leave evidence outside the interval. The app does not measure the match clock.
* [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events), [Microsoft's field manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml) and [configuration guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files) inform the supported combinations below. Existing user access only. Unknown versions are skipped and marked incomplete. All process-start SHA-256 values available in the selected window are compared locally to AC. Only aggregate observations, time anchors and the earliest AC hit ID leave this log worker. SHA-1, page, import and catalog hashes cannot fill in a missing SHA-256.
* [Microsoft App Control event semantics](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations), [Windows 11 example showing the requester field](https://github.com/pytorch/pytorch/issues/182008) and [published 3089 examples](https://community.norton.com/t/event-id-3033-due-to-norton-symamsi-dll/216941) inform the Code Integrity projection. The requester must match the selected name. Accept `Process Name` or `ProcessName` and reject conflicting values. Signing records can multiply for one decision. The optional comparison uses only [SHA256 Flat Hash in the decision record](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/appcontrol-debugging-and-troubleshooting), a typed 32-byte binary value. The [Authenticode field covers different bytes](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create).
* [Microsoft's named PUA category](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=PUA%3AWin32%2FGameCheat), [Defender events and action semantics](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) and [a 1116 event example](https://research.splunk.com/sources/588d6a99-14eb-4061-aec3-55cc54d11d6b/) inform the Defender adapter. Filter the [14 published names and one driver rule](CATALOG.md) at the source and after projection. Retain the names as category bits, count distinct detections, note same-ID follow-ups at or after the first alert and retain the earliest detection log time. Conflicting IDs cause a gap. Count blocked writes and audits separately. A response might be Allow. Do not infer remediation or use.
* The file reader uses [Windows CNG](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcrypthashdata) for whole-file SHA-256, [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) with [cache-only retrieval and chain checking](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data) and a [local catalog lookup](https://learn.microsoft.com/en-us/windows/win32/api/mscat/nf-mscat-cryptcatadminenumcatalogfromhash). Ambiguous signature failures stay unresolved. The [signature status example](https://learn.microsoft.com/en-us/windows/win32/seccrypto/example-c-program--verifying-the-signature-of-a-pe-file) explains the extra error check. Only the first SHA-256 catalog candidate is considered. Windows may read the same selected file again during trust checks.

| Provider | Accepted event ID and schema version | Use |
|---|---|---|
| Sysmon | 1 v5, 5 v3 | Start and exit by process GUID. No PID-only association. |
| Sysmon | 8 v2, 25 v5 | Distinct source and target cross-process thread or process-image warning, related to a known target lifetime. Review only. |
| Sysmon | 4 v3, 16 v3, 255 v3, 6 v4 | Service or configuration changes, errors and system-wide driver-load counts. No installation or abuse finding. |
| Sysmon | 7 v3, 10 v3 | Loaded images and process opens, queried after less frequent events. An open cannot establish a read, write or injection. |
| Code Integrity | 3076 v5, 3077 v5, 3089 v2 or v3 | Audit, block and linked signing details by activity ID. Only decisions with a game-name requester. |
| Windows Defender | 1116 v0, 1117 v0 | Exact catalog category and detection ID only. |
| Windows Defender | 1121 v0, 1122 v0 | Block or audit of the specified driver-write rule only. |

**Conflicting records.** The Windows reader compares numeric Sysmon and Code Integrity record IDs within the current source. It also checks process-start GUIDs before dropping irrelevant starts. A repeated record number in this raw query, or multiple starts with the same process GUID, makes the source incomplete. The reader drops the affected rows and any dependent process or thread associations. A discarded policy decision cannot retain signing details on its own. These checks use bounded, temporary numeric keys. Unrelated names and unmatched hashes stay out of the index. The aggregate number of hashes examined is a count of comparisons, even if a later collision suppresses an attribution.

**Optional file links.** When the player selects a file, its SHA-256 can match an outside program start, a game module load, a system driver load or a game-requested policy action. A specific image load needs a uniquely observed game start with a matching GUID. A selected-file thread or open link also needs a different source GUID matching the start with the selected bytes. A game launch matching the title filter is never classified as an external panel just because the user chose the game executable. Strict links exclude tied seconds and interactions at or beyond an observed closing boundary. A start outside the interval, absent logging, a missing hash or a different file build can leave no link. Repeated or contradictory identities cannot produce a selected-file attribution. [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) describes the fields and the limits of load and process events. A thread lead still requires human review of ordinary software. No file match alone adds a gameplay finding.

**Timing.** When requested and available, the first named Defender alert is compared with a single observed game start and its matching end. Ambiguous boundaries are labeled. This comparison uses recorded seconds. The game name, alert name and coincidence of times cannot establish interaction. Driver-rule events are kept separate.

These are narrow implementation allowlists. Public schema examples do not establish compatibility with every Windows version, configuration, locale or source retention policy. The release gate requires an isolated Windows test against the exact operational channels. See [validation](VALIDATION.md).
