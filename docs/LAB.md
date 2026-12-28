# MatchCheck 0.3 · controlled Windows rehearsal

**Current state** — the [test record](VALIDATION.md) covers a real restricted Windows process, typed synthetic observations, passive file fixtures and a hidden startup test of the actual packaged EXE. A clean standard-user Windows VM and a separately approved player pilot remain open. No test here requires a live game, cheat program, existing player's files or permission to weaken security.

## Repeatable developer run

Use the [prepared Windows build environment](DEVELOPMENT.md) and a regular local directory. Run `./tools/verify.ps1 -NativeFiles -Controlled -Browser -Benchmark`. The [controlled runner](../examples/controlled.rs) is available only with the synthetic build feature. It creates a GUID-qualified, temporary [Windows AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) with no requested capabilities. The parent grants this SID read and execute access to staged test objects only. No global permissions are changed. The test program verifies its own token, expected SID, lack of elevation and low integrity. Workers check their own tokens too. A private negative control and write-access attempt must both fail. The parent confirms the inert files stayed unchanged and removes the temporary profile and files.

This tests a Windows process boundary. It does not reproduce a separate kernel, another physical PC or a clean user's Windows event history. No network capability is requested. This is distinct from a packet capture. AppContainer setup is confined to the development test. No player build creates an AppContainer.

### Native Windows filter rehearsal

The `-Controlled` switch also runs a [test compiled only into the Rust test suite](../src/platform/native_test.rs). It asks Windows to create an [empty EVTX file](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtexportlog) under a new test directory using a unique, nonexistent source name and an impossible condition. Only initialization tolerates a missing test source. The subsequent [Windows queries](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery) use strict file mode. The test first checks that the file is empty, verifies that invalid syntax fails, runs all ten real filter expressions and checks cleanup. It never opens an operational channel. The test establishes that this Windows query parser accepts the filters. The fixture cannot establish whether a real provider populates each field.

## Optional Windows Sandbox staging

After packaging, `./tools/prepare-sandbox.ps1` verifies the archive, creates a new local folder and writes a [Windows Sandbox configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file). It maps only a new read-only folder containing the test ZIP and checksum. It disables networking, clipboard, virtual GPU, input audio, camera and printer redirection. No logon command runs. Keep the configuration private because it includes an absolute host path.

On a dedicated PC with Windows Sandbox already available, inspect the configuration and contents before opening it. Only the two verified files should appear under `C:\MatchCheckReadOnly` in the guest. Copy the archive to a guest-local directory before extracting it. The Windows Sandbox account can be administrative. An elevated session must stop at the app's permission gate. Do not lower that gate. Use a fresh standard-user VM for the non-elevated rehearsal. Close the guest after the test and remove its staged folder when permitted.

## Required clean-machine matrix

Use disposable, offline Windows 11 x64 images that contain no personal data. Test with a standard account and no developer runtimes. Keep photos, documents, clipboard and host drives outside the guest. A second reviewer should record the expected observation and actual result for every case.

| Exercise | Expected result |
|---|---|
| Check a separately provided ZIP digest, extract to an ordinary local Unicode folder, double-click normally | One window without installation or UAC. Stop on a warning. Record it without a bypass. |
| Leave both consent boxes empty, then decline an optional scope | No collection. The user can return to setup. A change in selected sources invalidates consent. |
| Setup in an environment without virtual TPM or Secure Boot | A relevant setup observation or a clear gap. No claim about cheating. |
| Match review without preconfigured logging | Missing or inaccessible sources are identified. No automatic installation, elevation, reconfiguration or green match clearance. |
| Approved laboratory images with pre-existing synthetic instrumentation | Compare known benign starts, activity, recorded policies and named event formats to the documented field list. Validate Windows query behavior and channel permissions separately from in-memory tests. Do not populate real security logs with fabricated records. |
| One known benign executable already in the lab | Check signature, byte identity and availability of whole-file hashes. Repeating with a renamed copy must not create a cheat finding. |
| Cancel while idle, during work and on a slow file | Running work stops. No completed result or automatic report. Verify no surviving workers, tasks or services. |
| Reopen a saved report privately. Change one byte on a copy. | The original displays the matching ID. A changed copy fails. A self-consistent replacement can still be forged. |
| Use a separate clean guest for Second PC | Matching game, role, code, UTC bounds and stable local start times within 900 seconds give two independent results. Wrong inputs, expired reports or unstable clocks must prevent pairing. |
| 720p, a different Windows language, 200% scale, Narrator and a contrast theme | Every control must remain accessible. Verify status without relying on color. |
| Approved lab instrumentation outside the guest | Record launch and shutdown times, file and registry changes, network activity, CPU, working set and persistence. Compare with an idle baseline. Investigate unexpected traffic, including Windows trust-provider behavior. |

Before sharing any executable with competitors, complete the [release gates](DEVELOPMENT.md#release-gates-and-next-work), including authorized publisher signing and independent verification. Program compatibility and detection accuracy need different evidence. Record blind spots and false referrals against known benign ground truth. Stop if the organizer disallows a check or an investigation is active.
