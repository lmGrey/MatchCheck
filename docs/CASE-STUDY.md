[MatchCheck](../README.md) / Engineering case study

# When deleting a record creates a false lead

A referee asks whether a particular file started a process that later created a thread in a game. The player has agreed to check one file. Keeping a list of everything else on their computer would go beyond the task.

Here is the problem. An unrelated record can contradict a match. Discard it too early and the remaining rows tell a more confident story than the data supports.

## Replay the case

**In a browser**, download and extract the source ZIP, then open `docs/Evidence-Lab.html`. Switch from C to B. The page toggles between two fixed examples verified against the Rust engine. It needs no scripts, network access or installation.

![The evidence lab showing two starts with identifier B and the resulting loss of the file association](evidence-lab.png)

On a [prepared development machine](DEVELOPMENT.md), run these commands in the project root.

```powershell
cargo run --offline --locked --example review_lab
cargo test --offline --locked --example review_lab
```

The [example](../examples/review_lab.rs) constructs typed events in memory. It uses the same identity checks, evidence analysis and observation encoding as the application. No game, PC check, event log access or sample binary is involved.

```text
Distinct identities    file starts 1   linked threads 1   Review needed
Conflicting identity   file starts 0   linked threads 0   Incomplete coverage
```

## Change one field

[Microsoft's Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) describes a process GUID for correlating events when Windows reuses process IDs. Event 1 records process creation. Event 8 describes a thread created in another process. Here A, B and C stand in for distinct GUIDs. Times are synthetic and independent of arrival order.

| Record | Time | What the reader sees | First run | Second run |
|---|---:|---|---|---|
| 1 | 101 | Game starts | A | A |
| 2 | 102 | A start has the selected file's exact digest | B | B |
| 3 | 110 | One process creates a thread in the game | B → A | B → A |
| 4 | 104 | Unrelated process starts | C | **B** |

In the first run, the selected file and the thread have one consistent link. The correct next step is to check the context. Legitimate software can interact with a game.

In the second run two different starts claim B. This is an intentionally contradictory trace. Normal numerical process ID reuse alone would not create that condition. If the reader simply dropped row 4 because its file did not match, the result would still name a link to the selected file.

## How the implementation handles the conflict

1. The [Windows reader](../src/platform/events.rs) extracts only the required fields. It notes record numbers and process-start keys for supported events before discarding unrelated payloads.
2. A [temporary index](../src/projection.rs) records repeated keys within this query. It retains no unrelated file paths or digests. After ingestion, it removes both sides of a disputed identity and events that depend on that identity. The batch records a coverage issue.
3. The [evidence analysis](../src/evidence.rs) and [file associations](../src/links.rs) work on the remaining records. The [result logic](../src/checks.rs) emits counts and uncertainty. The [report](../src/receipt.rs) omits the original process keys and selected file digest.

This costs temporary memory proportional to the bounded input. The coordinator permits at most 10,000 candidate rows across the chosen logs. A conservative duplicate rule can suppress valid evidence when identical records are delivered twice. That trade-off is deliberate. A referee can review original footage, but cannot recover missing context from a confident-looking count.

## What the tests establish

- All 24 arrival orders of **each** trace produce the same observation for that trace. The test checks the expected link counts and the issue on the conflicting case.
- A separate test compares both sets of counts and headings in the offline illustration with the actual Rust observations. The [browser tests](../tools/preview-test.mjs) check which result appears when the selected identifier changes.
- A cancelled batch loses the earlier matches. Its result cannot be decoded as a completed observation.
- The executable example checks reverse order, expected result labels and observation serialization. [Additional tests](../src/evidence/tests.rs) exercise time windows, event versions and other evidence boundaries.

These tests start after field projection. They cannot establish the integrity, availability or completeness of real Windows records. The [Windows validation record](VALIDATION.md) describes the separate operating-system tests and the remaining gaps.

[Visual tour](TOUR.md) · [Threat model](THREAT-MODEL.md) · [Developer guide](DEVELOPMENT.md)
