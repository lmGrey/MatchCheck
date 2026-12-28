//! Offline, immutable file safety references. See docs/sources.md.
//! These are malware fingerprints, never a list of banned players or cheat verdicts.

pub const ORIGIN: &str = "Activision Research, 24 Mar 2021, pp. 11-18";
pub const COUNT: usize = 61;
const DATA: &str = include_str!("../resources/activision-2021.sha256");

pub fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

pub fn hashes() -> &'static [[u8; 32]] {
    static HASHES: std::sync::OnceLock<Vec<[u8; 32]>> = std::sync::OnceLock::new();
    HASHES
        .get_or_init(|| {
            DATA.lines()
                .map(|s| decode_sha256(s).expect("invalid bundled indicator"))
                .collect()
        })
        .as_slice()
}
/// Public rule numbers are 1-based. Never expose the examined file's digest.
pub fn identify(digest: &[u8; 32]) -> Option<u16> {
    hashes()
        .iter()
        .position(|h| h == digest)
        .map(|v| v as u16 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn canonical_table_is_the_ordered_published_list() {
        let canonical = DATA.lines().collect::<Vec<_>>().join("\n");
        assert_eq!(
            crate::receipt::digest(canonical.as_bytes()).as_deref(),
            Some("a7517fbfcd0940c070abfb3735686d1424c0f7606736f2816f152e8c458af7a9")
        );
    }
    #[test]
    fn unique_reviewed_references() {
        let h = hashes();
        assert_eq!(h.len(), COUNT);
        assert_eq!(
            h.iter().collect::<std::collections::BTreeSet<_>>().len(),
            COUNT
        );
        assert_eq!(identify(&[0; 32]), None);
        for (i, v) in h.iter().enumerate() {
            assert_eq!(identify(v), Some(i as u16 + 1));
        }
        assert!(decode_sha256("abcd").is_none());
        assert!(decode_sha256(&" ".repeat(64)).is_none());
    }
}
