//! Small UTC-only clock. Do not infer a player's time zone or adjust for DST.
use crate::model::Window;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DAY: i64 = 86_400;
pub const MAX_AGE: i64 = 7 * DAY;
pub const MAX_WINDOW: i64 = 4 * 3600;
pub const PROFILE_START: i64 = 1_798_416_000; // 2026-12-28 00:00 UTC, checked by test.
pub const PROFILE_END: i64 = 1_829_952_000; // 2027-12-28 00:00 UTC.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |x| x.as_secs() as i64)
}

pub fn current(t: i64) -> bool {
    (PROFILE_START..PROFILE_END).contains(&t)
}
fn months(y: i64) -> [i64; 12] {
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}
fn days(y: i64) -> i64 {
    months(y).iter().sum()
}
pub fn format_utc(t: i64) -> String {
    if !(0..4_102_444_800).contains(&t) {
        return "Invalid UTC time".into();
    }
    let mut day = t / DAY;
    let mut y = 1970;
    while day >= days(y) {
        day -= days(y);
        y += 1;
    }
    let mut m = 1;
    for n in months(y) {
        if day < n {
            break;
        }
        m += 1;
        day -= n;
    }
    format!(
        "{y:04}-{m:02}-{:02} {:02}:{:02}:{:02}",
        day + 1,
        t / 3600 % 24,
        t / 60 % 60,
        t % 60
    )
}
pub fn clock(t: i64) -> String {
    format_utc(t).get(11..19).unwrap_or("unknown").to_string()
}
pub fn parse_utc(s: &str) -> Option<i64> {
    if !s.is_ascii() || !matches!(s.len(), 16 | 19) {
        return None;
    }
    let number = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, m, d, h, min) = (
        number(0, 4)?,
        number(5, 7)?,
        number(8, 10)?,
        number(11, 13)?,
        number(14, 16)?,
    );
    let sec = if s.len() == 19 { number(17, 19)? } else { 0 };
    if !(1970..=2099).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let day =
        (1970..y).map(days).sum::<i64>() + months(y)[..m as usize - 1].iter().sum::<i64>() + d - 1;
    let t = day * DAY + h * 3600 + min * 60 + sec;
    (format_utc(t).get(..s.len()) == Some(s)).then_some(t)
}
impl Window {
    pub fn validate(&self, at: i64) -> bool {
        self.start > 0
            && self.start < self.end
            && self.end <= at
            && self.start >= at.saturating_sub(MAX_AGE)
            && self.end - self.start <= MAX_WINDOW
    }
    pub fn contains(&self, t: i64) -> bool {
        (self.start..self.end).contains(&t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_clock() {
        assert_eq!(format_utc(PROFILE_START), "2026-12-28 00:00:00");
        assert_eq!(format_utc(PROFILE_END), "2027-12-28 00:00:00");
        assert!(!current(PROFILE_END));
    }
    #[test]
    fn roundtrip() {
        for v in [
            0,
            951782400,
            1_741_498_201,
            1_762_063_199,
            PROFILE_START,
            4_102_444_799,
        ] {
            assert_eq!(parse_utc(&format_utc(v)), Some(v));
        }
        assert!(parse_utc("2024-02-29 22:00").is_some());
        for s in [
            "2023-02-29 22:00",
            "2029-03-10 24:00:00",
            "2026-01-32 00:00",
            "2026-03-10 22:00Z",
            "💡123456789012",
        ] {
            assert_eq!(parse_utc(s), None);
        }
    }
    #[test]
    fn interval_boundaries() {
        let w = Window {
            start: PROFILE_START,
            end: PROFILE_START + MAX_WINDOW,
        };
        assert!(w.validate(w.end));
        assert!(!w.validate(w.end - 1));
        assert!(!w.validate(w.start + MAX_AGE + 1));
        assert!(w.contains(w.start) && !w.contains(w.end));
        assert!(
            !Window {
                start: i64::MIN,
                end: i64::MAX
            }
            .validate(0)
        );
    }
}
