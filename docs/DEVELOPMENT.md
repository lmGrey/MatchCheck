# Building and maintaining MatchCheck

Version 0.3.0 is a Windows 11 x64 internal test program. The actual reader, simulated reader and referee page are separate. The player ZIP has no scripts, external rule packs, demonstration switch, separate runtime or automatic update. Public source review is welcome. Distributing a Windows build to players still requires the gates below.

## Build on Windows

Use PowerShell 7, Rust 1.98.1 with the `x86_64-pc-windows-msvc` target, rustfmt, Clippy, MSVC Build Tools and Windows SDK 10.0.26100.0 or a compatible SDK with the x64 resource compiler. To specify another SDK path, set the `RC` environment variable to the absolute path to its rc.exe. Keep the pinned toolchain and lockfile. Runtime dependencies are Windows components. Rust crates are windows-sys 0.61.2 and windows-link 0.2.1. No package manager runs on a player's computer.

Use the project root for every command. A developer preparing a fresh toolchain can cache the pinned dependencies before going offline.

```powershell
rustup toolchain install 1.98.1 --profile minimal --component rustfmt --component clippy --target x86_64-pc-windows-msvc
cargo fetch --locked --target x86_64-pc-windows-msvc
```

| Command | Effect |
|---|---|
| `cargo run --offline --locked --example review_lab` | [Reproduce a disputed file association](CASE-STUDY.md) with four synthetic records. No app launch or game required. |
| `./tools/check-public.ps1` | Check the source list, sensitive text patterns, demo checksum, image metadata, offline page policies and local Markdown file links. Add `-CheckIndex` to verify that the Git index matches the list and tracked files are unchanged. Review every file manually as well. |
| `./tools/fixture.ps1` | One-command synthetic demo. Creates a separate optimized QA build, extracts it into a Unicode path and drives hidden Win32 controls. Open the BMP files, text and status in `target/qa-screens`. |
| `./tools/preview.ps1` | Builds the single-file offline walkthrough at `dist/MatchCheck-Preview.html` from the fourteen approved synthetic screens in this kit. It contains no JavaScript or executable and runs no checks. |
| `./tools/verify.ps1` | Formatting, strict Clippy in both feature modes, Rust tests, report compatibility checks, cancellation and hidden UI tests. |
| `./tools/verify.ps1 -NativeFiles -Controlled -Benchmark -Browser` | Adds eight local-drive tests, a native Windows query test on a blank EVTX file, a temporary Windows AppContainer test, a 24-run release benchmark and an offline browser regression. Requires a regular local project folder, permission to create hard links under target, Node.js, Playwright resolvable from Node and installed Chrome. No existing player files are required. Run subsets with the corresponding switches. |
| `./tools/package.ps1 -IncludeSources` | Rebuilds the unsigned player using the default feature set. Writes the two-member internal ZIP, a browser-only review kit, a separate developer kit and one SHA-256 file per archive under `dist`. Omit `-IncludeSources` to build only the player. |
| `./tools/controlled.ps1` | Builds an inert program with a throwaway Windows AppContainer profile and no capabilities. Verifies the security token and synthetic file boundaries, runs the test coordinator and workers, and checks cleanup. The temporary ACLs apply to fresh test objects under target only. This program never queries live logs. |
| `./tools/prepare-sandbox.ps1` | Stages a configuration and two verified files for a later [offline Windows Sandbox rehearsal](LAB.md). Does not launch a sandbox or enable features. |
| `./tools/smoke.ps1` | Checks the final archive against the build output and launches the packaged EXE hidden. Exercises just its own window's navigation, then closes cleanly. Never presses Run. |
| `Get-FileHash -Algorithm SHA256 -LiteralPath .\dist\MatchCheck-0.3.0-win64-INTERNAL-TEST.zip` | Compare with the separate digest from a trusted source. A digest obtained with the file is only a corruption check. |

The offline pages use content security policies with hashes for the reviewed style and script blocks. After editing a block in the worksheet or evidence lab, review the change and update only its corresponding [SHA-256 source expression](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src). Use the block content with LF line endings, including its leading and trailing newlines, encoded in UTF-8. The [public file check](../tools/check-public.ps1) verifies the hashes and allowed directives. Someone who can replace a page can also replace its policy. These checks do not authenticate the download.

After reviewing changes to the synthetic captures or captions, run `./tools/preview.ps1 -RefreshSource` to update the checked-in HTML. The regular preview build rejects outdated markup. Add any new intended public files individually to [the source list](../tools/public-files.txt). Never add session exports.

The [output writer](../tools/artifacts.ps1) creates a new file in the destination folder before replacing a package, checksum or preview. The private Windows build appends dependency notices from the installed Rust toolchain and locked Windows crates to its guide. The packaging step checks those notices against fixed hashes and stops if they differ. The public source contains [links and attribution](../resources/player-guide.txt) for these dependencies. No project license has been selected.

Use a trusted local checkout. The helper scripts never install prerequisites, publish files or change Windows policy. If scripts are disallowed, use the approved manual review procedure. Keep the helper scripts out of any player archive.

## Where to work

| Workstream | Source and contract | State |
|---|---|---|
| Integration | [Main](../src/main.rs), [coordinator](../src/run.rs), [isolated workers](../src/isolate.rs), [native UI](../src/ui/mod.rs), [resources](../build.rs) | Consent, standard-user gate, progress, game guard, cancellation, player and QA builds integrated. |
| Windows evidence | [Platform](../src/platform.rs), [event projections](../src/platform/events.rs), [Defender](../src/platform/defender.rs) | Local settings and bounded named log queries. Live source compatibility still requires an authorized environment. |
| Evidence and review | [Typed models](../src/model.rs), [joins](../src/evidence.rs), [file associations](../src/links.rs), [catalog](../src/catalog.rs), [outcomes](../src/checks.rs), [receipts](../src/receipt.rs), [referee desk](Referee.html) | Reviewed source distinctions, static profiles, report validation and mock adjudication. Tournament rules remain disabled. |
| File handling | [Binary reader](../src/filecheck.rs), [path validation](../src/filecheck/local.rs), [offline trust](../src/filecheck/trust.rs), [report I/O](../src/filecheck/report_io.rs) | Inert file and report tests pass. One embedded Microsoft signature verified. A wider policy, trust and storage matrix is pending. |

Keep report changes in sync across the parser, the renderer and the fixed examples. Test the native UI separately from log interpretation.

## Runtime contract

* Self-test starts with a private, setup-only draft. The internal code placeholder never appears on a shared receipt. Consent is reset when switching to a referee mode.
* A validated request fixes the game, mode, code, sources, selected file and half-open UTC window. Required sources are nonempty. The user can decline. Setup does not fall back from a failed match.
* The UI listens to a local coordinator. Every evidence job gets its own worker in a kill-on-close job with a restricted handle list. One reader operates at a time. The worker accepts a fixed vocabulary over bounded anonymous pipes. No arbitrary command or user path appears in a command line.
* Individual ceilings are 3 seconds per readiness item, 8 seconds per log and 14 seconds for a file, within a 30-second coordinator budget. One second is reserved for shutdown checks. Up to 10,000 total candidate rows are examined. Capacity is reserved for later channels. High-volume Sysmon 7 and 10 are read after the principal events. Timeouts can leave later sources unassessed. Only one selected file up to 256 MiB is hashed. Trust services can reread it.
* When Sysmon or Code Integrity and a file are selected, read the file before logs. Only that worker sees the path. Its reply has an additional transient SHA-256 field carried in an anonymous pipe. The coordinator validates that it is consistent with the file reference. Only the opted-in Sysmon or Code Integrity worker receives this digest. Discarded path and hash fields cannot be serialized by the report type. Second PC queries starts only from Sysmon and never receives Code Integrity.
* The status banner is recomputed from typed facts. Activity counts describe matching records. Actual game usage is a separate question. Read [the rule register](sources.md) before adding fields, launch names or sources.
* Report text is canonical ASCII with CRLF line endings. The first section is human-readable. Version 0.3 uses the MC2 grammar, profiles WZ-02, CS2-02 and OW-02, and separate internal and synthetic rendering markers. Receipts from earlier releases fail closed. A versioned facts section is parsed into bounded typed records. The final line is a SHA-256 of the preceding text. Its first 12 hex digits form the comparison ID. The reader regenerates the entire document and compares exact bytes, expected scope, age and profile. A forged but internally consistent document remains possible.
* To revise a profile, update validity bounds, display strings, the resource version, approved references, tests, source register and release notes together. Preserve old ID meanings. Only change the reference-table pin after independent review. The build date in ZIP metadata is fixed for stable packaging. Linker reproducibility on different machines is not assumed.

## Release gates and next work

1. **[Isolated compatibility rehearsal](LAB.md).** Use a fresh, standard-user Windows 11 x64 VM with no developer runtime, no personal data and networking disabled. Verify launch, no events available, timeouts, optional file access, report round trip, unavailability and removal. Use documented benign signed and unsigned fixtures. Test builds with and without pre-existing logging, different locales, OS accessibility settings and a 720p call. Compare against known fixture truth. Never obtain real cheat samples.
2. **Operational validation.** With explicit, bounded permission on a dedicated test system, check each provider's actual fields, types, versions, volume and access. Confirm UI responsiveness and game-start cancellation. Measure app and worker CPU, memory, I/O and network activity using an authorized test environment. No production detection-rate claim follows from synthetic cases.
3. **Trust and packaging.** Review the dependency tree, licensing, threat model, event rules and publisher requirements. Obtain authorized code-signing identity through the project owner. Build a separately reviewed release, sign and timestamp after all binary changes, verify the signed extracted executable, and publish the exact expected signer and final ZIP digest independently. The internal packaging script intentionally refuses signed or unmarked builds. See [Microsoft's SignTool guidance](https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-sign-a-file). Never request a SmartScreen bypass.
4. **Opt-in pilot.** After authorization, have volunteers rehearse the complete call, including decline, missing logs, alternate review, disagreement and deletion. Record anonymous denominators by profile, successful checks per attempted source, independently reviewed false referrals and time percentiles. No personal files or private histories.
5. **Future value.** Prioritize a reliable match timeline and reviewed event-specific references, followed by more validated launcher variants. Keep unsupported versions explicit. No speculative filenames, blanket sanctions or live game instrumentation.

A pilot and distribution of a player executable require separate authorization. There is no recurring monitoring, automatic update or automated publication.
