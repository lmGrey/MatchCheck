![MatchCheck · Offline match review for players and referees · Designed by lmGrey](docs/matchcheck.svg)

**[Visual tour](docs/TOUR.md)** · **[Reproduce the evidence case](docs/CASE-STUDY.md)** · **[Test results](docs/VALIDATION.md)** · **[Build guide](docs/DEVELOPMENT.md)**

# MatchCheck

What can a referee responsibly learn from a player's Windows PC over a screen share?

I designed MatchCheck around that question. A player chooses what to check, sees what the referee would see and decides whether to share it. A referee can record competing explanations alongside the original footage. **Missing evidence carries no suspicion.**

This repository contains a Rust and Win32 prototype, a synthetic evidence lab and a browser-only referee worksheet. The Windows build is unsigned and reserved for private testing. No player download is offered.

## Try it without a game

**On GitHub**, start with the [illustrated tour](docs/TOUR.md) or the [fictional report](docs/demo-report.txt). No installation is needed.

**Offline**, use **Code → Download ZIP** and extract the folder. Open one of these pages in a browser. They work locally without scanning the computer.

| Open | Try |
|---|---|
| `docs/Evidence-Lab.html` | Change one identifier and see why a finding disappears. |
| `docs/Walkthrough.html` | Use the arrow keys to explore 14 screens from the Windows app. |
| `docs/Referee.html` | Rehearse a call with a session code, footage notes and two reviews. |

![Private self-test with the Windows boot mode, TPM version and Secure Boot checks listed before consent](docs/self-test.png)

## One record changes the answer

A selected file appears to have started a process that created a thread in a game. Another start, unrelated to the file, claims the same process identifier. If privacy filtering drops that row too early, a referee sees an unsupported association.

The [four-record case study](docs/CASE-STUDY.md) shows how MatchCheck discards unrelated details while retaining enough information to catch the conflict. Run it in a [prepared Windows development environment](docs/DEVELOPMENT.md).

```powershell
cargo run --offline --locked --example review_lab
```

```text
Distinct identities    file starts 1   linked threads 1   Review needed
Conflicting identity   file starts 0   linked threads 0   Incomplete coverage
```

The [regression test](examples/review_lab.rs) tries all 24 arrival orders for each trace. No game or live record is involved.

## Reading the result

| Result | What a referee can conclude |
|---|---|
| [Green · Setup or one file](docs/green.png) | The completed checks raised no flags within that scope. |
| [Yellow · Incomplete](docs/incomplete.png) | Evidence is missing or continuity is unknown. Record the gap. |
| [Yellow · Review](docs/review.png) | A specific observation needs context. Check permitted software, timing and original footage. |
| [Red · Security warning](docs/red.png) | An exact historical malware fingerprint matched. Keep the file closed and seek security support. |

No color proves cheating or fair play. A match review cannot turn green. Neither an unsigned program nor a name like RUT or AIO identifies a cheat.

## Scope and limits

- **Private self-test** reads three Windows settings. It needs no game, referee code or saved report. All checks use process names to pause if a supported game might be open.
- **Referee checks** support Warzone, Counter-Strike 2 and Overwatch profiles. The user can select existing Sysmon, Code Integrity and Defender records within an agreed UTC window, or privately choose one local file. No live game memory, screen contents, browser history or remote access.
- **Two PCs** require [two voluntary runs](docs/paired.png). Pairing compares report fields. It cannot establish that separate computers were present, connected or used to assist play.
- **Evidence** includes 14 exact Microsoft alert names, one driver rule and 61 historical malware hashes from Activision Research. The [catalog](docs/CATALOG.md) explains each source. No verified current commercial Warzone cheat feed is included.

## Inspect the engineering

| Question | Where to look |
|---|---|
| What can the local computer hide or change? | [Threat model](docs/THREAT-MODEL.md) · [Report checks](src/receipt.rs) |
| How is work bounded and cancelled? | [Coordinator](src/run.rs) · [Windows workers](src/isolate.rs) |
| How do observations become findings? | [Source register](docs/sources.md) · [Identity checks](src/projection.rs) · [Decision logic](src/checks.rs) |
| What was tested and what remains? | [Windows validation](docs/VALIDATION.md) · [Lab procedure](docs/LAB.md) · [Release gates](docs/DEVELOPMENT.md#release-gates-and-next-work) |

Product concept, workflow and design direction by [@lmGrey](https://github.com/lmGrey). This independent project has no publisher endorsement or independent security audit.

[Security and privacy reporting](SECURITY.md) · [Player guide and dependency credits](resources/player-guide.txt)
