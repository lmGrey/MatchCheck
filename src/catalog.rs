//! Immutable review-only catalog. IDs are one-based bit positions in receipts.
//! Microsoft Security Intelligence names and publication dates, transcribed
//! from the individual public descriptions linked in docs/CATALOG.md.
//! Category labels describe a Windows alert. None identifies a specific game.
/// Windows Defender ASR rule for attempted writes of vulnerable signed
/// drivers. A block or audit never establishes that a driver loaded.
pub const DRIVER_RULE: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5";
pub fn driver_ids() -> [String; 4] {
    let upper = DRIVER_RULE.to_ascii_uppercase();
    [
        format!("{{{DRIVER_RULE}}}"),
        format!("{{{upper}}}"),
        DRIVER_RULE.into(),
        upper,
    ]
}
pub const EDITION: &str = "MS-2026-12-28";
pub const LABELS: &[(&str, &str)] = &[
    ("PUA:Win32/GameCheat", "2023-08-21"),
    ("PUA:Win32/GameHack", "2018-03-14"),
    ("PUA:Win64/GameHack", "2023-08-28"),
    ("HackTool:Win32/GameHack", "2016-06-23"),
    ("HackTool:Win64/GameHack", "2019-02-02"),
    ("HackTool:Win32/GameHack!MSR", "2019-09-23"),
    ("Trojan:Win32/GameHack", "2017-10-04"),
    ("HackTool:Win32/GameHack!MTB", "2019-11-13"),
    ("Trojan:Win64/GameHack!MSR", "2024-02-14"),
    ("Trojan:Win64/GameHack!MTB", "2024-02-26"),
    ("HackTool:Win32/GameHack!AMTB", "2025-05-20"),
    ("Trojan:Win32/Gamehack!atmn", "2026-12-08"),
    ("HackTool:Win64/GameHack!AMTB", "2026-12-09"),
    ("HackTool:Win32/Gamehack!atmn", "2026-12-22"),
];
pub const MASK: u16 = (1u16 << LABELS.len()) - 1;

pub fn matching(name: &[u16]) -> Option<u16> {
    LABELS
        .iter()
        .position(|(s, _)| name.iter().copied().eq(s.encode_utf16()))
        .map(|i| 1u16 << i)
}

pub fn describe(bits: u16) -> String {
    LABELS
        .iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(i, (name, _))| format!("MS-{:02} {name}", i + 1))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn ordered_catalog_is_pinned() {
        let data = std::iter::once(DRIVER_RULE.to_string())
            .chain(LABELS.iter().map(|(name, date)| format!("{name}\t{date}")))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            crate::receipt::digest(data.as_bytes()).as_deref(),
            Some("fc74020b75e7969f223ed18c00ff1473eee48e376cef2dbcea8fd92096d88637")
        );
    }

    #[test]
    fn names_are_exact_and_individually_sourced() {
        let citations = include_str!("../docs/CATALOG.md");
        assert_eq!(LABELS.len(), 14);
        for (i, (name, date)) in LABELS.iter().enumerate() {
            let key = format!("MS-{:02}", i + 1);
            assert!(citations.lines().any(|l| l.starts_with(&format!(
                "| {key} | [{name}](https://www.microsoft.com/en-us/wdsi/"
            )) && l.contains(date)));
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":/!".contains(&b))
            );
            let test = |s: &str| matching(&s.encode_utf16().collect::<Vec<_>>());
            assert_eq!(test(name), Some(1 << i));
            assert_eq!(test(&format!("{name}.other")), None);
            assert_eq!(test(&name.to_lowercase()), None);
            assert_eq!(describe(1 << i), format!("{key} {name}"));
        }
        for other in [
            "AIO",
            "RUT",
            "GameHack.exe",
            "PUABundler:Win32/CheatEngine",
            "Warzone RAT",
        ] {
            assert_eq!(matching(&other.encode_utf16().collect::<Vec<_>>()), None);
        }
    }
}
