[MatchCheck](../README.md) / Visual tour

# A review from both sides of the call

All examples use fictional data. To step through the screens offline, extract the repository and open `docs/Walkthrough.html` in a browser. The images show the Windows interface. They cannot start a check.

## 1 · Start privately

The first screen explains exactly what Self-test reads. Keep supported games closed. In the Windows test build, review both confirmations and choose **Run self-test**. No Warzone installation, account or code is needed. The result stays in the window.

![The self-test result shows boot mode, TPM version and Secure Boot. No report controls are shown.](self-result.png)

[See the first screen](self-test.png) · [See how a referee setup result differs](green.png)

## 2 · Agree on the scope

**Referee checks** opens the review options. The six-character code is a short label for this call. A referee can generate it in the worksheet and read it aloud. Never use a login code. Choose a profile and agree on an interval in UTC before selecting any existing logs. A person can decline or stop.

![A fictional Warzone review with a UTC window and separate controls for each evidence source](match.png)

[Referee setup](setup.png) · [Game profiles](games.png) · [Review with no Sysmon](policy-only.png)

## 3 · Ask what the result actually says

This fictional review found an association in the selected records. A legitimate utility could create a similar interaction. The Defender category may concern something else entirely. Review the context of each observation separately.

![A yellow review result with three Windows settings, three log sources and a selected file](review.png)

[Read the exact example report](demo-report.txt) · [Try the evidence lab](CASE-STUDY.md) · [Compare with incomplete coverage](incomplete.png) · [See a historical malware warning](red.png) · [See system colors](system-review.png)

A gap is a reason to record uncertainty. A security warning is a reason to keep a file closed and seek help. Neither justifies a penalty.

## 4 · Keep two computers separate

If a second owner agrees, use the same code, game and UTC interval for a separate **Second PC** run. Start the checks within 15 minutes of one another. Stop sharing before opening or saving a file. Compare both displayed IDs with the original call.

![Two independent sets of checks with separate report IDs and coverage statements](paired.png)

[Secondary setup](second.png) · [Private comparison](compare.png)

The app cannot establish a physical link, who owns each device or whether information traveled between them. It never discovers other PCs or calculates a combined score.

## 5 · Review the original footage

Open `docs/Referee.html` locally. Keep it private. Use **Session** for the event rules and IDs, **Footage** to record moments in the original source and **Reviews** for the two written assessments. Treat copies of one clip as the same source. The page does not upload notes. Browser or print systems may retain copies.

![The offline referee worksheet showing the Session tab and the three-step review sequence](referee-session.png)

The code and a matching report ID help a referee compare two copies. A person controlling a computer can still fabricate a plausible local report. Read the [threat model](THREAT-MODEL.md) before drawing conclusions.

[Reproduce a false association](CASE-STUDY.md) · [Test record](VALIDATION.md) · [Back to the project](../README.md)
