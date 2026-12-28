//! Only compiled with ui-harness. No collection, only fixed observations.
use crate::{checks::*, model::*, receipt};
pub fn simulate(message: &str) -> Result<String, Issue> {
    if let Some(file) = message.strip_prefix("LinkFile\n") {
        let obs = simulate(&format!("File\n{file}"))?;
        return Ok(format!("{obs}\n{}", "a5".repeat(32)));
    }
    let o = match message {
        "Firmware" => Observation::direct(Check::Firmware, Value::Firmware(Firmware::Uefi)),
        "Tpm" => Observation::direct(Check::Tpm, Value::Tpm(Tpm::V2)),
        "SecureBoot" => Observation::direct(Check::SecureBoot, Value::Secure(true)),
        s if s.starts_with("File\n") => {
            let (signature, indicator) = match s {
                "File\nfixture-red.exe" => (Signature::Unsigned, Some(4)),
                "File\nfixture-amber.dll" => (Signature::Unsigned, None),
                _ => (Signature::Embedded, None),
            };
            Observation::direct(
                Check::File,
                Value::Binary {
                    signature,
                    indicator,
                },
            )
        }
        s => {
            let mut parts = s.split(' ');
            let kind = parts.next().ok_or(Issue::Malformed)?;
            let mut stamp = || {
                parts
                    .next()
                    .ok_or(Issue::Malformed)?
                    .parse::<i64>()
                    .map_err(|_| Issue::Malformed)
            };
            let w = Window {
                start: stamp()?,
                end: stamp()?,
            };
            parts.next().ok_or(Issue::Malformed)?;
            let game = parts
                .next()
                .and_then(Game::lookup)
                .ok_or(Issue::Malformed)?;
            let selected = parts.next().and_then(crate::indicators::decode_sha256);
            let second = kind == "Starts";
            match kind {
                "Sysmon" if selected.is_none() => {
                    Observation::absent(Check::Sysmon, Issue::Missing)
                }
                "Sysmon" | "Starts" | "Integrity" => {
                    let source = if kind == "Integrity" {
                        Source::CodeIntegrity
                    } else {
                        Source::Sysmon
                    };
                    let b = crate::platform::simulated_batch(
                        source,
                        w,
                        game.filter(),
                        crate::platform::Compare { second, selected },
                    )?;
                    Observation::journal_for(&b, w, selected, second)
                }
                "Defender" => {
                    let d = crate::platform::simulated_alerts(w)?;
                    Observation {
                        check: Check::Defender,
                        examined: d.examined as u32,
                        issue: d.issue,
                        value: Value::Defender {
                            alerts: d.alerts as u32,
                            responses: d.responses as u32,
                            labels: d.labels,
                            drivers: d.drivers,
                            first: d.first,
                        },
                    }
                }
                _ => return Err(Issue::Failed),
            }
        }
    };
    Ok(receipt::encode(&o))
}
