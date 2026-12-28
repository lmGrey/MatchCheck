# MatchCheck 0.3.0 · Windows validation record

28 December 2026 UTC · Windows 11 x64 build 26300 · Rust 1.98.1 MSVC · Windows SDK 10.0.26100.0 · PowerShell 7 · Node 22 and headless Chrome for the browser material.

**Internal test passed. Player distribution is still on hold.** All observations about game activity and suspicious files in the UI exercises came from fixtures. No player's computer, account, matches, security history or files were examined. These tests measure implementation behavior. They cannot establish sensitivity, false referrals, superiority to another checker or compatibility with a live game.

## Windows package

| Output | Bytes | SHA-256 |
|---|---:|---|
| MatchCheck-0.3.0-win64-INTERNAL-TEST.zip | 329,833 | `0c1ad5bc2c8593816e49ad72d667a10f05efcea70ea466bed39be6e9b580e88d` |
| MatchCheck.exe | 699,904 | `0df9e517c33619c6d4525d85e69a0a9c1296b81ddf3b0c5743661d70bdf23126` |

The Windows ZIP contains the unsigned GUI and README.txt only. The build checks reference-table digests, version markers, Windows flags, absence of known harness strings and the contents of the compressed members. Check the archive against a digest obtained independently. A local checksum cannot authenticate an unknown publisher.

A rebuild from the separately extracted developer kit, on this machine in a different path with the same toolchain, reproduced the EXE and Windows ZIP byte for byte. The offline review kit contains exactly three standalone HTML pages and a text guide. The three archives were checked against their separate checksum files.

In 12 consecutive smoke tests, the extracted, byte-checked Windows executable opened hidden under a Unicode path. The first Run control appeared after 73–121 ms including startup and polling. Eleven navigation actions per launch covered the private home screen, referee controls, help, profiles, scopes and the secondary role. Each run closed with exit code zero and cleaned up its own extracted files. Run was never pressed. No setup, event or file check ran against the host.

The repeated run followed two fixes to the [navigation test](../examples/window_smoke.rs) and [cleanup](../tools/smoke.ps1). The test now waits for the new page's final control, and cleanup retries transient sharing and lock errors for up to two seconds.

The Windows SDK tools showed an x64 PE32+ GUI, `asInvoker`, `uiAccess=false`, PerMonitorV2, ASLR, DEP, Control Flow Guard and dependent-load flag 0x800. Direct imports were Windows components. No separate Visual C++ runtime DLL, browser runtime or HTTP library was imported directly. Static checks do not measure network traffic or runtime behavior of Windows trust services.

## Controlled Windows tests

* **85 distinct Rust tests passed.** The default run passed 51 library tests, 22 report tests and three [evidence lab tests](CASE-STUDY.md). The normal-drive run passed all 16 file tests, including the eight file tests deferred by the first run. The ninth deferred test passed separately in the native Windows query exercise. The same 22 report tests passed with synthetic data enabled. The total excludes repeats. Formatting and strict Clippy passed.
* **Restricted process.** A temporary Windows AppContainer with a unique SID, low integrity and no requested capabilities ran the synthetic test program and its workers. Token checks passed. A staged read succeeded. A write attempt and a separate private-file read were denied. The fixture remained unchanged, and the temporary profile and files were removed. Tests covered both roles, result colors, a modified receipt, cancellation and pairing. This was one Windows kernel and one computer. See [lab setup](LAB.md).
* **Windows records.** The tests created real Windows projection contexts, used typed synthetic event values and exercised the production field decoder. Installed provider templates corroborated the supported Defender 1116, 1117, 1121 and 1122 field names and the Code Integrity 3076, 3077 and 3089 layouts. No operational channel was queried. The [schema table](sources.md#windows-evidence-contract) defines what must be tested against laboratory sources.
* **Native Windows queries.** Windows accepted all ten production XPath filters against a temporary, empty EVTX file. It rejected the intentionally invalid control with `ERROR_EVT_INVALID_QUERY`. The [test](../src/platform/native_test.rs) verified the file was empty and removed it. An earlier attempt to use a private ETL marker returned Windows error 425, so no positive match against a file-backed event is claimed. The shipped app reads selected channels only and has no trace-file import.
* **Conflicting identifiers.** With typed synthetic events, a matching process start and an unrelated start with the same record number or process GUID lost their file attribution in either order on either role. Related thread evidence was suppressed. A separate policy test preserved an unrelated audit after dropping a contradictory block and its signing details.
* **Files.** Temporary inert bytes under RUT.exe, AIO.exe, a neutral DLL name and non-Latin filenames produced no name-driven finding. Changed bytes changed the digest. A disposable copy of the build SDK's signed rc.exe returned an embedded signature. The file test did not launch it. Other cases exercised size and mutation guards, hard-link rejection, write exclusion, rollback, bounded reads and creating new reports without overwriting a file.
* **Workers.** Round trips, cancellation, a zero deadline, stalled work, a maximum-size request and oversized input were exercised. A 250 ms deadline released a deliberately stalled worker in 270 ms.
* **30 native UI states at four scales.** Hidden controls were checked at 96, 120, 144 and 192 DPI for bounds, labels, tab order, game and scope changes, time inputs, private controls, cancellation, import failures and simulated game startup. Cancellation took 2 ms on the recorded functional pass. The [system-color branch](system-review.png) rendered without a change to host settings. It still needs actual contrast-theme and Narrator testing.
* **Browser material.** The [referee worksheet](Referee.html) passed offline checks at 320, 360, 720, 960 and 1280 pixels. Tests included the five concern guides, two-PC fields, UTC rollover, ID comparisons, note privacy, plain-text handling, print and reset. Both the source and standalone walkthroughs passed all 14 screens at 375, 720 and 1280 pixels, including keyboard navigation. The [evidence lab](CASE-STUDY.md) passed both identifier choices at 320, 375, 720, 880 and 1280 pixels. The browser tests saw no external page requests.

## Publication and privacy checks

The [source check](../tools/check-public.ps1) validates the allowlist, local links, synthetic report checksum, PNG chunk types, common credential patterns and offline page policies. In separate checks, the validator rejected a change to the stylesheet, a script whitespace change and a relaxed default page policy. The extracted walkthrough and lab both worked with JavaScript disabled. The referee worksheet requires its bundled script.

A temporary Windows hard-link fixture showed that the [package output writer](../tools/artifacts.ps1) replaced the selected file without changing another name of the prior file. The Windows selection test rejected directional controls in filenames and accepted ordinary Arabic, Hebrew and combining characters. A trusted checkout and local build directory are still required.

On 28 December 2026, an [OSV batch query](https://google.github.io/osv.dev/api/) returned no advisories for the two locked crates, `windows-sys` 0.61.2 and `windows-link` 0.2.1. This check excludes the operating system, compiler and developer tools. A dependency lookup cannot certify an application as secure.

## Ten synthetic outcomes

The separate QA package was extracted into a Unicode path. Its [example report](demo-report.txt) is marked fictitious and cannot be opened as a player report. All ten results matched expectations.

| Scenario | Observed |
|---|---|
| Private self-test without a game or code | [Green for three settings](self-result.png), no export |
| Warzone setup with three known values | [Green for setup](green.png) |
| Warzone with missing Sysmon and a policy audit | [Yellow incomplete](incomplete.png) |
| Warzone with policy evidence and a selected file, without Sysmon | [Yellow incomplete](policy-only.png) |
| Warzone with seven checks, a selected file and a named alert | [Yellow review](review.png) |
| Secondary Windows PC with two selected sources | Yellow review, [separate results after pairing](paired.png) |
| File with a simulated historical malware digest | [Red security warning](red.png) |
| File with a simulated unsigned binary | Yellow review |
| Counter-Strike 2 setup with three known values | Green for setup |
| Overwatch with uncertain coverage | Yellow incomplete |

## Performance

Run `./tools/fixture.ps1 -Benchmark` for 24 repetitions per row. Initial hidden window creation and first mount took 10.67 ms in the running release harness. The workflows include Windows controls, synthetic workers and polling. They exclude live log queries, large file reads and real trust verification.

| Operation | Median | 95th percentile |
|---|---:|---:|
| Mount setup controls | 7.643 ms | 14.857 ms |
| Three setup observations | 63.217 ms | 82.247 ms |
| Seven observations | 130.170 ms | 164.602 ms |
| Cancel through reset | 13.132 ms | 19.999 ms |
| Analyze 10,000 projected events | 1.262 ms | 1.911 ms |

The parent process peaked at 13,537,280 working-set bytes. Across the loop it used 2.188 seconds of CPU. Windows reported 8,766 read and 7,878 write transfer bytes, including IPC. Child processes are excluded. Real costs depend on the sources, files and machine.

The 10,000-row test measures analysis of an already-projected batch. Version 0.3 shares the identity index across analysis steps and avoids cloning the batch. In an earlier run with the previous data path, the median was 2.290 ms. Repeated medians with the revised path were 1.241, 1.257, 1.267 and 1.262 ms. The 95th percentile varied across runs. These figures characterize one synthetic workload on one machine. They give no estimate of live query time.

## Outstanding work

Windows Sandbox was unavailable on this host. The [staging utility](../tools/prepare-sandbox.ps1) produced a validated configuration and a read-only mapping containing only the ZIP and checksum. No separate guest booted. The [clean-machine matrix](LAB.md#required-clean-machine-matrix) and [release gates](DEVELOPMENT.md#release-gates-and-next-work) still require a fresh standard-user Windows VM, real provider and access checks in a dedicated lab, a multi-machine exercise, compatibility and privacy review, network and persistence measurements, authorized publisher signing and a separately approved opt-in pilot. No live cheat sample is needed.
