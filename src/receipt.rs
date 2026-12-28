//! A bounded text report with an exact, versioned fact grammar. Recalculate the
//! entire report on import. Checksums catch changes against a separate receipt,
//! not a person fabricating an entire new report on a client they control.
use crate::{
    calendar::{self, format_utc},
    checks::*,
    indicators,
    model::*,
};
use std::fmt::Write;

pub const MAX_REPORT: usize = 16_384;
const SEP: &str = "--- Checked observations v2 ---\r\n";

macro_rules! tokens {
    ($name:ident, $ty:ident, [$($member:ident),+ $(,)?]) => {
        fn $name(s:&str)->Option<$ty>{match s {$(stringify!($member)=>Some($ty::$member),)+_=>None}}
    };
}
tokens!(
    read_check,
    Check,
    [
        Firmware, Tpm, SecureBoot, Sysmon, Starts, Integrity, Defender, File
    ]
);
tokens!(read_mode, Mode, [Setup, Match, Second, File]);
tokens!(
    read_signature,
    Signature,
    [
        Embedded,
        Catalog,
        Unsigned,
        Invalid,
        Untrusted,
        UnknownOffline
    ]
);
tokens!(
    read_issue,
    Issue,
    [
        Missing,
        Denied,
        Unsupported,
        Unavailable,
        Malformed,
        Truncated,
        TimedOut,
        UnsafePath,
        TooLarge,
        Changed,
        Failed
    ]
);

/// Also used for a short-lived worker's output. Only numbers and enumerated
/// codes are ever serialized. No disk paths, arbitrary text or machine IDs.
pub fn encode(o: &Observation) -> String {
    let detail = match o.value {
        Value::Unavailable => "-".into(),
        Value::Firmware(f) => format!("{f:?}"),
        Value::Tpm(t) => format!("{t:?}"),
        Value::Secure(on) => u8::from(on).to_string(),
        Value::Binary {
            signature,
            indicator,
        } => format!("{signature:?} {}", indicator.unwrap_or_default()),
        Value::Decisions {
            audits,
            blocks,
            details,
            links,
        } => format!(
            "{audits} {blocks} {details} {} {} {} {} {}",
            u8::from(links.compared),
            links.comparable,
            links.file_audits,
            links.file_blocks,
            links.first.unwrap_or_default()
        ),
        Value::Defender {
            alerts,
            responses,
            first,
            labels,
            drivers,
        } => format!(
            "{alerts} {responses} {} {labels} {} {} {}",
            first.unwrap_or_default(),
            drivers.blocks,
            drivers.audits,
            drivers.first.unwrap_or_default()
        ),
        Value::Activity(a) => {
            let (reference, when) = a.indicator.unwrap_or_default();
            let l = a.links;
            let g = l.game.unwrap_or(Window { start: 0, end: 0 });
            format!(
                "{} {} {} {} {} {} {} {} {} {} {reference} {when} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                a.starts,
                a.exits,
                a.opens,
                a.images,
                a.drivers,
                a.threads,
                a.alerts,
                a.disruptions,
                a.unlinked,
                a.lead_time.unwrap_or_default(),
                a.starts_seen,
                a.comparable,
                u8::from(l.compared),
                l.image_comparable,
                l.driver_comparable,
                l.file_drivers,
                l.file_starts,
                l.file_modules,
                l.file_opens,
                l.file_threads,
                l.first.unwrap_or_default(),
                l.chains,
                g.start,
                g.end
            )
        }
    };
    let issue = o
        .issue
        .map(|i| format!("{i:?}"))
        .unwrap_or_else(|| "OK".into());
    format!("{:?} {issue} {} {detail}", o.check, o.examined)
}
fn reference(s: &str) -> Option<Option<u16>> {
    let n = s.parse::<u16>().ok()?;
    if n as usize > indicators::COUNT {
        return None;
    }
    Some((n != 0).then_some(n))
}
fn stamp(s: &str, window: Option<Window>) -> Option<Option<i64>> {
    let n = s.parse::<i64>().ok()?;
    if n == 0 {
        Some(None)
    } else if window?.contains(n) {
        Some(Some(n))
    } else {
        None
    }
}
fn counter(s: &str) -> Option<u32> {
    let n = s.parse::<u32>().ok()?;
    (n <= MAX_RECORDS as u32).then_some(n)
}
pub fn decode(s: &str, window: Option<Window>) -> Option<Observation> {
    if s.len() > 240 || !s.is_ascii() {
        return None;
    }
    let mut it = s.split(' ');
    let check = read_check(it.next()?)?;
    let issue = match it.next()? {
        "OK" => None,
        x => Some(read_issue(x)?),
    };
    let examined = counter(it.next()?)?;
    if check.is_log() && window.is_none() || !check.is_log() && examined != 0 {
        return None;
    }
    let tok = it.next()?;
    let value = if tok == "-" {
        if issue.is_none() || examined != 0 {
            return None;
        }
        Value::Unavailable
    } else {
        if !check.is_log() && issue.is_some() {
            return None;
        }
        match check {
            Check::Firmware => Value::Firmware(match tok {
                "Uefi" => Firmware::Uefi,
                "Bios" => Firmware::Bios,
                _ => return None,
            }),
            Check::Tpm => Value::Tpm(match tok {
                "V2" => Tpm::V2,
                "V1" => Tpm::V1,
                "Absent" => Tpm::Absent,
                _ => return None,
            }),
            Check::SecureBoot => Value::Secure(match tok {
                "1" => true,
                "0" => false,
                _ => return None,
            }),
            Check::File => Value::Binary {
                signature: read_signature(tok)?,
                indicator: reference(it.next()?)?,
            },
            Check::Integrity => {
                let (audits, blocks, details) =
                    (counter(tok)?, counter(it.next()?)?, counter(it.next()?)?);
                if audits + blocks + details > examined || (audits + blocks == 0 && details != 0) {
                    return None;
                }
                let links = PolicyLinks {
                    compared: match it.next()? {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    },
                    comparable: counter(it.next()?)?,
                    file_audits: counter(it.next()?)?,
                    file_blocks: counter(it.next()?)?,
                    first: stamp(it.next()?, window)?,
                };
                let matched = links.file_audits + links.file_blocks;
                if links.comparable > audits + blocks
                    || (!links.compared && links.comparable != 0)
                    || links.file_audits > audits
                    || links.file_blocks > blocks
                    || matched > links.comparable
                    || (matched > 0) != links.first.is_some()
                {
                    return None;
                }
                Value::Decisions {
                    audits,
                    blocks,
                    details,
                    links,
                }
            }
            Check::Defender => {
                let (alerts, responses) = (counter(tok)?, counter(it.next()?)?);
                let first = stamp(it.next()?, window)?;
                let labels = it.next()?.parse::<u16>().ok()?;
                let drivers = DriverSignals {
                    blocks: counter(it.next()?)?,
                    audits: counter(it.next()?)?,
                    first: stamp(it.next()?, window)?,
                };
                if labels & !crate::catalog::MASK != 0
                    || labels.count_ones() > alerts
                    || (labels == 0) != (alerts == 0)
                    || responses > alerts
                    || alerts + responses + drivers.blocks + drivers.audits > examined
                    || drivers.first.is_some() != (drivers.blocks + drivers.audits != 0)
                    || first.is_some() != (alerts != 0)
                {
                    return None;
                }
                Value::Defender {
                    alerts,
                    responses,
                    first,
                    labels,
                    drivers,
                }
            }
            Check::Sysmon | Check::Starts => {
                let mut a = Activity {
                    starts: counter(tok)?,
                    exits: counter(it.next()?)?,
                    opens: counter(it.next()?)?,
                    images: counter(it.next()?)?,
                    drivers: counter(it.next()?)?,
                    threads: counter(it.next()?)?,
                    alerts: counter(it.next()?)?,
                    disruptions: counter(it.next()?)?,
                    unlinked: counter(it.next()?)?,
                    lead_time: stamp(it.next()?, window)?,
                    indicator: None,
                    ..Default::default()
                };
                a.indicator = match (reference(it.next()?)?, stamp(it.next()?, window)?) {
                    (None, None) => None,
                    (Some(r), Some(t)) => Some((r, t)),
                    _ => return None,
                };
                a.starts_seen = counter(it.next()?)?;
                a.comparable = counter(it.next()?)?;
                let l = &mut a.links;
                l.compared = match it.next()? {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                };
                l.image_comparable = counter(it.next()?)?;
                l.driver_comparable = counter(it.next()?)?;
                l.file_drivers = counter(it.next()?)?;
                l.file_starts = counter(it.next()?)?;
                l.file_modules = counter(it.next()?)?;
                l.file_opens = counter(it.next()?)?;
                l.file_threads = counter(it.next()?)?;
                l.first = stamp(it.next()?, window)?;
                l.chains = counter(it.next()?)?;
                l.game = match (stamp(it.next()?, window)?, stamp(it.next()?, window)?) {
                    (None, None) => None,
                    (Some(start), Some(end)) if start < end && a.starts == 1 && a.exits == 1 => {
                        Some(Window { start, end })
                    }
                    _ => return None,
                };
                if l.chains > a.opens.min(a.threads)
                    || l.image_comparable > a.images + a.unlinked
                    || l.driver_comparable > a.drivers
                    || l.file_drivers > l.driver_comparable
                    || l.file_modules > a.images.min(l.image_comparable)
                    || l.file_starts > a.comparable
                    || a.starts + l.file_starts > a.starts_seen
                    || l.file_threads > a.threads
                    || l.file_opens > a.opens
                    || l.file_starts == 0 && l.file_threads + l.file_opens > 0
                    || (l.file_starts + l.file_modules + l.file_drivers > 0) != l.first.is_some()
                    || !l.compared && l.has_file_facts()
                    || check == Check::Starts
                        && (a.starts
                            + a.exits
                            + a.opens
                            + a.images
                            + a.drivers
                            + a.threads
                            + a.alerts
                            + a.disruptions
                            + a.unlinked
                            > 0
                            || a.starts_seen != examined && issue.is_none())
                {
                    return None;
                }
                if a.alerts
                    + a.threads
                    + a.starts_seen
                    + a.exits
                    + a.opens
                    + a.images
                    + a.drivers
                    + a.disruptions
                    + a.unlinked
                    > examined
                    || a.starts + u32::from(a.indicator.is_some()) > a.starts_seen
                    || a.comparable > a.starts_seen
                    || a.indicator.is_some() && a.comparable == 0
                    || (a.alerts + a.threads > 0) != a.lead_time.is_some()
                    || a.starts == 0 && a.alerts + a.threads + a.images + a.opens > 0
                {
                    return None;
                }
                Value::Activity(a)
            }
        }
    };
    let o = Observation {
        check,
        value,
        issue,
        examined,
    };
    (it.next().is_none() && encode(&o) == s).then_some(o)
}

#[cfg(windows)]
pub fn digest(b: &[u8]) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0; 32];
    // SAFETY: unkeyed SHA-256 on an explicitly sized byte slice. No handles persist.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            b.as_ptr(),
            u32::try_from(b.len()).ok()?,
            out.as_mut_ptr(),
            32,
        )
    };
    if status < 0 {
        return None;
    }
    Some(out.iter().map(|n| format!("{n:02x}")).collect())
}

pub fn valid_report(r: &Report) -> bool {
    valid_code(&r.code)
        && calendar::current(r.start)
        && calendar::current(r.finish)
        && (r.start..=r.start + MAX_SECONDS as i64 + 3).contains(&r.finish)
        && r.scope.validate(r.start)
        && r.items.len() <= 7
        && r.items.iter().all(|item| {
            let usable = r
                .items
                .iter()
                .any(|f| matches!(f.value, Value::Binary { .. }));
            if let Value::Decisions { links, .. } = item.value
                && links.compared != usable
            {
                return false;
            }
            if let Value::Activity(a) = item.value {
                if a.links.compared != usable {
                    return false;
                }
                if a.links.file_starts > 0
                    && let Some(id) = r
                        .items
                        .iter()
                        .find(|f| f.check == Check::File)
                        .and_then(Observation::reference)
                    && a.indicator.is_none_or(|(reference, _)| reference != id)
                    && a.comparable <= a.links.file_starts
                {
                    return false;
                }
            }
            true
        })
        && r.items.iter().map(|i| i.check).eq(r.scope.checks())
        && r.items
            .iter()
            .all(|i| decode(&encode(i), r.scope.window) == Some(*i))
        && r.items.iter().map(|i| i.examined as usize).sum::<usize>() <= MAX_RECORDS
}

#[cfg(windows)]
pub fn render(r: &Report) -> Option<String> {
    if !valid_report(r) {
        return None;
    }
    let scope = &r.scope;
    let outcome = r.outcome();
    let build = if cfg!(feature = "ui-harness") {
        "DEMO FICTITIOUS DATA ONLY"
    } else {
        "INTERNAL TEST ONLY"
    };
    let mut doc = format!(
        "MatchCheck {VERSION} / {} / {build}\r\nLocal Windows readings. Unauthenticated. No fair-play certification.\r\n\r\nCode  {}    |    {}    |    {}\r\n",
        scope.game.profile(),
        r.code,
        scope.mode.title(),
        scope.game.name()
    );
    if matches!(scope.mode, Mode::Setup | Mode::Match) {
        doc.push_str("Setup values are local readings. Event eligibility and publisher attestation are separate.\r\n");
    }
    if scope.mode == Mode::Second {
        doc.push_str(
            "Voluntary second-PC check. No setup, cross-device or game interaction check.\r\n",
        );
    }
    if scope.mode == Mode::Match && scope.game == Game::Warzone {
        doc.push_str("Call of Duty HQ may include other game modes.\r\n");
    }
    write!(
        doc,
        "Run   {} to {} UTC\r\n",
        format_utc(r.start),
        format_utc(r.finish)
    )
    .ok()?;
    if let Some(w) = scope.window {
        write!(
            doc,
            "Selected interval   {} to {} UTC (end excluded)\r\n",
            format_utc(w.start),
            format_utc(w.end)
        )
        .ok()?;
        doc.push_str("Windows log times may lag actual activity. No independent clock or continuous capture verified.\r\n");
    }
    write!(
        doc,
        "{}    {}    |    Checks completed  {} of {}\r\n{}\r\n{}\r\n\r\n",
        outcome.label(),
        outcome.headline(),
        r.complete(),
        r.items.len(),
        r.next(),
        scope.excluded()
    )
    .ok()?;
    for o in &r.items {
        write!(
            doc,
            "{}    {}{}\r\n  {}\r\n",
            o.check.title(),
            o.short(),
            if o.missing() { " [incomplete]" } else { "" },
            o.context()
        )
        .ok()?;
        if o.check.is_log() {
            write!(doc, "  Candidate records examined  {}\r\n\r\n", o.examined).ok()?;
        }
    }
    if let Some(note) = r.timing() {
        write!(doc, "\r\n{note}\r\n").ok()?;
    }
    if scope.defender {
        write!(
            doc,
            "\r\nAlert catalog {} / {} names and one vulnerable-driver rule. General Windows security categories.\r\n",
            crate::catalog::EDITION,
            crate::catalog::LABELS.len()
        )
        .ok()?;
    }
    if scope.sysmon
        && scope.file
        && !r
            .items
            .iter()
            .any(|o| matches!(o.value,Value::Activity(a) if a.links.compared))
    {
        doc.push_str("\r\nNo selected-file comparison was available in Sysmon.\r\n");
    }
    if scope.integrity
        && scope.file
        && !r
            .items
            .iter()
            .any(|o| matches!(o.value,Value::Decisions{links,..} if links.compared))
    {
        doc.push_str("\r\nNo selected-file comparison was available in Code Integrity.\r\n");
    }
    if scope.sysmon || scope.file {
        write!(doc,"\r\nSafety reference AC / {} historical fingerprints / {}.\r\nA match indicates a potential security risk. It does not establish cheating.\r\n",indicators::COUNT,indicators::ORIGIN).ok()?;
    }
    doc.push_str("\r\nCompare this receipt with the live call. A checksum cannot prove who generated it.\r\n");
    doc.push_str(SEP);
    let w = scope.window.unwrap_or(Window { start: 0, end: 0 });
    write!(
        doc,
        "MC2 {} {:?} {} {} {} {} {} {}\r\n",
        r.code,
        scope.mode,
        r.start,
        r.finish,
        w.start,
        w.end,
        u8::from(r.clock_shift),
        scope.game.profile()
    )
    .ok()?;
    for o in &r.items {
        write!(doc, "{}\r\n", encode(o)).ok()?;
    }
    let checksum = digest(doc.as_bytes())?;
    write!(doc, "SHA256 {checksum}\r\n").ok()?;
    (doc.len() <= MAX_REPORT).then_some(doc)
}

/// A transcription aid for a referee who actually watched the live check.
/// It identifies the canonical text, not an authenticated author or computer.
#[cfg(windows)]
pub fn report_id(r: &Report) -> Option<String> {
    let text = render(r)?;
    let (_, hash) = text.rsplit_once("SHA256 ")?;
    Some(format!("{}-{}-{}", &hash[..4], &hash[4..8], &hash[8..12]).to_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Damaged,
    WrongCode,
    Expired,
    WrongScope,
}

/// Interpret no user-provided markup or messages. Nested, free-text or
/// duplicated sections fail the full byte-for-byte reconstruction check.
#[cfg(windows)]
pub fn read(
    bytes: &[u8],
    expected: &str,
    mode: Mode,
    game: Game,
    now: i64,
) -> Result<Report, Reject> {
    if bytes.is_empty() || bytes.len() > MAX_REPORT || !bytes.is_ascii() {
        return Err(Reject::Damaged);
    }
    let doc = std::str::from_utf8(bytes).map_err(|_| Reject::Damaged)?;
    let r = parse(doc).ok_or(Reject::Damaged)?;
    if render(&r).as_deref() != Some(doc) {
        return Err(Reject::Damaged);
    }
    if !valid_code(expected) || r.code != expected {
        return Err(Reject::WrongCode);
    }
    if mode != r.scope.mode || game != r.scope.game {
        return Err(Reject::WrongScope);
    }
    if !(r.finish..=r.finish + calendar::MAX_AGE).contains(&now) || !calendar::current(now) {
        return Err(Reject::Expired);
    }
    Ok(r)
}
#[cfg(windows)]
fn parse(doc: &str) -> Option<Report> {
    let mut lines = doc.split_once(SEP)?.1.lines();
    let mut header = lines.next()?.split(' ');
    if header.next()? != "MC2" {
        return None;
    }
    let code = header.next()?;
    if !valid_code(code) {
        return None;
    }
    let mode = read_mode(header.next()?)?;
    let start = header.next()?.parse().ok()?;
    let finish = header.next()?.parse().ok()?;
    let ws = header.next()?.parse().ok()?;
    let we = header.next()?.parse().ok()?;
    let window = (ws != 0 || we != 0).then_some(Window { start: ws, end: we });
    let clock_shift = match header.next()? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let game = Game::lookup(header.next()?)?;
    if header.next().is_some() {
        return None;
    }
    let mut items = Vec::new();
    loop {
        let line = lines.next()?;
        if line.starts_with("SHA256 ") {
            break;
        }
        if items.len() >= 7 {
            return None;
        }
        items.push(decode(line, window)?);
    }
    let has = |k| items.iter().any(|o| o.check == k);
    let scope = Scope {
        game,
        mode,
        window,
        sysmon: has(Check::Sysmon) || has(Check::Starts),
        integrity: has(Check::Integrity),
        defender: has(Check::Defender),
        file: has(Check::File),
    };
    Some(Report {
        code: code.to_string(),
        scope,
        start,
        finish,
        items,
        clock_shift,
    })
}

/// Operational freshness rule for a joint review call. This compares local
/// timestamps. It cannot authenticate two different computers or operators.
pub const PAIR_SPAN: u64 = 15 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairReject {
    Invalid,
    Session,
    Clock,
}
impl PairReject {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Invalid => {
                "Cannot validate that report. Use an original, unedited second-PC report of this version."
            }
            Self::Session => {
                "The role, game, code or UTC window differs. Compare both original reports individually."
            }
            Self::Clock => {
                "Check the clocks. Both runs must be recent, stable and started within 15 minutes of each other."
            }
        }
    }
}

#[cfg(windows)]
pub fn pair(game: &Report, second: &[u8], now: i64) -> Result<Report, PairReject> {
    if !valid_report(game) {
        return Err(PairReject::Invalid);
    }
    if game.scope.mode != Mode::Match {
        return Err(PairReject::Session);
    }
    let other =
        read(second, &game.code, Mode::Second, game.scope.game, now).map_err(|e| match e {
            Reject::Damaged => PairReject::Invalid,
            Reject::Expired => PairReject::Clock,
            Reject::WrongCode | Reject::WrongScope => PairReject::Session,
        })?;
    if other.scope.window != game.scope.window {
        return Err(PairReject::Session);
    }
    if !(game.finish..=game.finish + calendar::MAX_AGE).contains(&now)
        || game.clock_shift
        || other.clock_shift
        || game.start.abs_diff(other.start) > PAIR_SPAN
    {
        return Err(PairReject::Clock);
    }
    Ok(other)
}
