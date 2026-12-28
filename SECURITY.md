# Reporting a security or privacy problem

MatchCheck is an independent Windows prototype. The default branch is the only version under active development. There is no supported player binary, trusted update channel or hosted collection service.

## Share the minimum

1. If this repository offers **Security → Report a vulnerability**, use that private GitHub form. Otherwise open an issue titled **Request for private contact** with no technical or personal details. Wait for a private channel before sharing details.
2. Privately describe the affected commit, the expected boundary, what happened instead and the smallest safe reproduction with made-up data. An example would be a cancelled run leaving a previous result on screen.
3. Never post actual reports, Windows logs, player names, codes, footage, private paths, files from a player, credentials or suspected malware. Do not ask someone to weaken protections, collect a new sample or repeat a check on a live match.

If a local file raises a warning, keep it closed and contact your own security support. This repository does not accept files for analysis or adjudicate player disputes.

## Scope

The [threat model](docs/THREAT-MODEL.md) describes consent, evidence limits and retained fields. Unexpected collection, a private path in a report, unsafe file handling, a false association, an incorrect result after a timeout and a mismatch between the published source and packaging instructions all merit review.

A report is readable text with a checksum. The user controls the computer and its clock. A matching checksum or session code cannot establish who ran the program, authenticate the PC or guarantee completeness. The [validation record](docs/VALIDATION.md) separates tested behavior from the remaining release work.

This project has no affiliation with a game publisher or tournament operator. Please use the event's established appeal process for a disputed result.
