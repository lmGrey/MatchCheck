//! Only the local channel, provider, approved record types and UTC window
//! are queried. No raw XML, full event messages or event-supplied paths leave
//! this module. Other than numeric join keys the projection is lossy by design.
use super::{issue, last_issue, matches_name, valid_names};
use crate::model::{Batch, Budget, Event, Issue, MAX_RECORDS, Source, Subject, Window};
use crate::projection::ProjectedIds;
use std::collections::BTreeSet;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError};
use windows_sys::Win32::System::EventLog::*;
use windows_sys::core::{PCWSTR, w};

#[path = "defender.rs"]
pub(super) mod defender;
#[path = "values.rs"]
mod values;
use values::Buffer;

const BATCH: usize = 32;
// Query high-volume opens and image loads last. These disjoint filters
// share the same deadline, record limit and local record-number namespace.
const SYS_IDS: &[u16] = &[1, 4, 5, 6, 8, 16, 25, 255];
const CONTEXT_IDS: &[u16] = &[7, 10];
const CI_IDS: &[u16] = &[3076, 3077, 3089];
const HEADER: &[PCWSTR] = &[
    w!("Event/System/EventID"),
    w!("Event/System/Version"),
    w!("Event/System/EventRecordID"),
    w!("Event/System/TimeCreated/@SystemTime"),
    w!("Event/System/Correlation/@ActivityID"),
];
const PROCESS: &[PCWSTR] = &[
    w!("Event/EventData/Data[@Name='Image']"),
    w!("Event/EventData/Data[@Name='ProcessGuid']"),
    w!("Event/EventData/Data[@Name='Hashes']"),
];
// Sysmon's 8 and 10 use different capitalization in existing schemas.
const DRIVER_HASH: &[PCWSTR] = &[w!("Event/EventData/Data[@Name='Hashes']")];
const START_HASH: &[PCWSTR] = &[
    w!("Event/EventData/Data[@Name='ProcessGuid']"),
    w!("Event/EventData/Data[@Name='Hashes']"),
];
const CROSS: &[PCWSTR] = &[
    w!("Event/EventData/Data[@Name='TargetImage']"),
    w!("Event/EventData/Data[@Name='TargetProcessGuid']"),
    w!("Event/EventData/Data[@Name='TargetProcessGUID']"),
    w!("Event/EventData/Data[@Name='SourceProcessGuid']"),
    w!("Event/EventData/Data[@Name='SourceProcessGUID']"),
];
// Do not substitute "SHA256 Hash". That is an Authenticode hash.
const FLAT_FIELD: &[PCWSTR] = &[w!("Event/EventData/Data[@Name='SHA256 Flat Hash']")];
const DECISION: &[PCWSTR] = &[
    w!("Event/EventData/Data[@Name='Process Name']"),
    w!("Event/EventData/Data[@Name='ProcessName']"),
];

// Reviewed field projections. See docs/sources.md. Unknown versions are
// incomplete, including future schemas with coincidentally similar fields.
fn supported(source: Source, id: u16, version: u8) -> bool {
    match source {
        Source::Sysmon => matches!(
            (id, version),
            (1 | 25, 5) | (4 | 5 | 7 | 10 | 16 | 255, 3) | (6, 4) | (8, 2)
        ),
        Source::CodeIntegrity => matches!((id, version), (3076 | 3077, 5) | (3089, 2 | 3)),
    }
}
fn requester<'a>(a: Option<&'a [u16]>, b: Option<&'a [u16]>) -> Result<Option<&'a [u16]>, Issue> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(Issue::Malformed),
        _ => Ok(a.or(b)),
    }
}

// EvtQuery handles are created, consumed and closed on the same worker thread.
struct Handle(EVT_HANDLE);
impl Handle {
    fn new(value: EVT_HANDLE) -> Result<Self, Issue> {
        if value == 0 {
            Err(last_issue())
        } else {
            Ok(Self(value))
        }
    }

    fn context(fields: &[PCWSTR]) -> Result<Self, Issue> {
        // SAFETY: callers supply static, nul-terminated XPath literals only.
        Self::new(unsafe {
            EvtCreateRenderContext(fields.len() as u32, fields.as_ptr(), EvtRenderContextValues)
        })
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this handle was produced by a successful Evt* call.
        unsafe {
            EvtClose(self.0);
        }
    }
}

/// Own all returned records even on early cancellation or parser failure.
struct Page([EVT_HANDLE; BATCH]);
impl Drop for Page {
    fn drop(&mut self) {
        for &h in &self.0 {
            if h != 0 {
                // SAFETY: only populated slots written by EvtNext are nonzero.
                unsafe {
                    EvtClose(h);
                }
            }
        }
    }
}

enum Channel {
    Title(Source),
    SysmonContext,
    StartsOnly,
    DriverRule,
    Defender(&'static [(&'static str, &'static str)]),
}

fn scoped_query(source: Channel, window: Window) -> Result<(PCWSTR, String), Issue> {
    if window.start < 0
        || window.end <= window.start
        || window.end - window.start > crate::calendar::MAX_WINDOW
        || window.end >= 4_102_444_800
    {
        return Err(Issue::Malformed);
    }
    let (channel, provider, ids, filter) = match source {
        Channel::Title(Source::Sysmon) => (
            w!("Microsoft-Windows-Sysmon/Operational"),
            "Microsoft-Windows-Sysmon",
            SYS_IDS,
            String::new(),
        ),
        Channel::StartsOnly => (
            w!("Microsoft-Windows-Sysmon/Operational"),
            "Microsoft-Windows-Sysmon",
            &[1][..],
            String::new(),
        ),
        Channel::SysmonContext => (
            w!("Microsoft-Windows-Sysmon/Operational"),
            "Microsoft-Windows-Sysmon",
            CONTEXT_IDS,
            String::new(),
        ),
        Channel::Title(Source::CodeIntegrity) => (
            w!("Microsoft-Windows-CodeIntegrity/Operational"),
            "Microsoft-Windows-CodeIntegrity",
            CI_IDS,
            String::new(),
        ),
        Channel::DriverRule => (
            w!("Microsoft-Windows-Windows Defender/Operational"),
            "Microsoft-Windows-Windows Defender",
            &[1121, 1122][..],
            format!(
                " and EventData[{}]",
                crate::catalog::driver_ids()
                    .iter()
                    .map(|id| format!("Data[@Name='ID']='{id}'"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        ),
        Channel::Defender(labels) => (
            w!("Microsoft-Windows-Windows Defender/Operational"),
            "Microsoft-Windows-Windows Defender",
            &[1116, 1117][..],
            format!(
                " and EventData[{}]",
                labels
                    .iter()
                    .map(|(name, _)| format!("Data[@Name='Threat Name']='{name}'"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        ),
    };
    let utc = |seconds| crate::calendar::format_utc(seconds).replace(' ', "T") + ".0000000Z";
    let start = utc(window.start);
    let end = utc(window.end);
    let types = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    // Raw XPath, not XML. No user input is interpolated. Fewer than 20 predicates.
    let xpath = format!(
        "*[System[Provider[@Name='{provider}'] and ({types}) and TimeCreated[@SystemTime >= '{start}' and @SystemTime < '{end}']]{filter}]"
    );
    Ok((channel, xpath))
}

fn open(source: Channel, window: Window) -> Result<Handle, Issue> {
    let (channel, xpath) = scoped_query(source, window)?;
    let wide: Vec<u16> = xpath.encode_utf16().chain([0]).collect();
    // SAFETY: fixed local channel, terminating NULs, no file or remote session.
    Handle::new(unsafe {
        EvtQuery(
            0,
            channel,
            wide.as_ptr(),
            EvtQueryChannelPath | EvtQueryForwardDirection,
        )
    })
}

/// Reject ambiguous duplicate SHA256 entries, unsupported digest types and
/// malformed values. This function only receives Sysmon 1's named Hashes data.
fn usable_sha256(text: &[u16]) -> Option<[u8; 32]> {
    let s = String::from_utf16(text).ok()?;
    let mut result = None;
    for entry in s.split(',') {
        let Some((label, hash)) = entry.trim().split_once('=') else {
            continue;
        };
        if !label.eq_ignore_ascii_case("SHA256") {
            continue;
        }
        if result.is_some() {
            return None;
        }
        result = Some(crate::indicators::decode_sha256(hash)?);
    }
    result.filter(|digest| *digest != [0; 32])
}

#[cfg(test)]
fn restricted_hash(text: &[u16], restricted: &[[u8; 32]]) -> Option<[u8; 32]> {
    usable_sha256(text).filter(|d| restricted.contains(d))
}

fn title(path: Option<&[u16]>, names: &[&str]) -> Result<bool, Issue> {
    let name = path
        .and_then(|s| s.rsplit(|&u| u == 92 || u == 47).next())
        .filter(|s| !s.is_empty())
        .ok_or(Issue::Malformed)?;
    Ok(matches_name(name, names))
}

fn classify(
    path: Option<&[u16]>,
    names: &[&str],
    digest: Option<[u8; 32]>,
) -> Result<Option<Subject>, Issue> {
    if digest.is_some() {
        Ok(Some(Subject::Restricted))
    } else {
        Ok(title(path, names)?.then_some(Subject::Game))
    }
}

#[derive(Clone, Copy, Default)]
pub struct Compare {
    pub selected: Option<[u8; 32]>,
    pub second: bool,
}

struct Projection<'a> {
    header: Handle,
    ids: ProjectedIds,
    // Only contexts relevant to the selected source are created.
    image: Handle,
    with_hash: Option<Handle>,
    cross: Option<Handle>,
    scratch: Buffer,
    names: &'a [&'a str],
    restricted: &'a [[u8; 32]],
    starts_seen: usize,
    comparable: usize,
    image_comparable: usize,
    driver_comparable: usize,
    policy_comparable: usize,
    flat: Option<Handle>,
    driver: Option<Handle>,
    compare: Compare,
}
impl<'a> Projection<'a> {
    fn new(
        source: Source,
        names: &'a [&'a str],
        restricted: &'a [[u8; 32]],
        compare: Compare,
    ) -> Result<Self, Issue> {
        let sys = source == Source::Sysmon;
        Ok(Self {
            header: Handle::context(HEADER)?,
            ids: ProjectedIds::default(),
            image: Handle::context(if sys { &PROCESS[..2] } else { DECISION })?,
            with_hash: (sys
                && (!restricted.is_empty() || compare.selected.is_some() || compare.second))
                .then(|| Handle::context(if compare.second { START_HASH } else { PROCESS }))
                .transpose()?,
            cross: (sys && !compare.second)
                .then(|| Handle::context(CROSS))
                .transpose()?,
            scratch: Buffer::new(),
            names,
            restricted,
            starts_seen: 0,
            comparable: 0,
            image_comparable: 0,
            driver_comparable: 0,
            policy_comparable: 0,
            flat: (!sys && compare.selected.is_some())
                .then(|| Handle::context(FLAT_FIELD))
                .transpose()?,
            driver: (sys && !compare.second && compare.selected.is_some())
                .then(|| Handle::context(DRIVER_HASH))
                .transpose()?,
            compare,
        })
    }

    fn project(
        &mut self,
        record: EVT_HANDLE,
        source: Source,
        window: Window,
    ) -> Result<Option<Event>, Issue> {
        let h = self.scratch.render(&self.header, record, HEADER.len())?;
        let mut event = Event {
            id: u16::try_from(h.number(0)?).map_err(|_| Issue::Malformed)?,
            version: u8::try_from(h.number(1)?).map_err(|_| Issue::Malformed)?,
            record: h.number(2)?,
            at: h.seconds(3)?,
            activity: if source == Source::CodeIntegrity {
                h.guid(4)?
            } else {
                None
            },
            subject: Subject::Unknown,
            process: None,
            actor: None,
            sha256: None,
        };
        if event.record == 0 || !(window.start..window.end).contains(&event.at) {
            return Err(Issue::Malformed);
        }
        self.ids.record(event.record);
        if source == Source::Sysmon && event.id == 1 {
            self.starts_seen += 1;
        }
        if !supported(source, event.id, event.version) {
            return Err(Issue::Unsupported);
        }

        if self.compare.second {
            if source != Source::Sysmon || event.id != 1 {
                return Err(Issue::Malformed);
            }
            // Only the two fields this role needs. No program image or user.
            let fields = self.scratch.render(
                self.with_hash.as_ref().ok_or(Issue::Failed)?,
                record,
                START_HASH.len(),
            )?;
            event.process = fields.guid(0)?;
            self.ids.start(event.process, event.record);
            let Some(digest) = fields.string(1)?.and_then(usable_sha256) else {
                return Ok(None);
            };
            self.comparable += 1;
            if !self.restricted.contains(&digest) && self.compare.selected != Some(digest) {
                return Ok(None);
            }
            event.subject = Subject::Restricted;
            event.sha256 = Some(digest);
            if event.process.is_none_or(|id| id == 0) {
                return Err(Issue::Malformed);
            }
            return Ok(Some(event));
        }
        match (source, event.id) {
            (Source::Sysmon, 4 | 16 | 255) => {} // Only event metadata.
            (Source::Sysmon, 6) => {
                if let Some(context) = &self.driver {
                    let fields = self.scratch.render(context, record, 1)?;
                    if let Some(hash) = fields.string(0)?.and_then(usable_sha256) {
                        self.driver_comparable += 1;
                        if self.compare.selected == Some(hash) {
                            event.sha256 = Some(hash)
                        }
                    }
                }
            }
            (Source::Sysmon, 1 | 5 | 7 | 25) => {
                let hashed = (event.id == 1 || (event.id == 7 && self.compare.selected.is_some()))
                    && self.with_hash.is_some();
                let (context, n) = if hashed {
                    (self.with_hash.as_ref().ok_or(Issue::Failed)?, 3)
                } else {
                    (&self.image, 2)
                };
                let fields = self.scratch.render(context, record, n)?;
                if event.id == 1 {
                    event.process = fields.guid(1)?;
                    self.ids.start(event.process, event.record);
                }
                if event.id == 7 && hashed {
                    if !title(fields.string(0)?, self.names)? {
                        return Ok(None);
                    }
                    event.subject = Subject::Game;
                    if let Some(digest) = fields.string(2)?.and_then(usable_sha256) {
                        self.image_comparable += 1;
                        if self.compare.selected == Some(digest) {
                            event.sha256 = Some(digest);
                        }
                    }
                } else {
                    if hashed && let Some(digest) = fields.string(2)?.and_then(usable_sha256) {
                        self.comparable += 1;
                        if self.restricted.contains(&digest)
                            || (self.compare.selected == Some(digest)
                                && !title(fields.string(0)?, self.names)?)
                        {
                            event.sha256 = Some(digest);
                        }
                    }
                    let Some(subject) = classify(fields.string(0)?, self.names, event.sha256)?
                    else {
                        return Ok(None);
                    };
                    event.subject = subject;
                }
                if event.id != 1 {
                    event.process = fields.guid(1)?;
                }
                if event.subject == Subject::Restricted && event.process.is_none_or(|id| id == 0) {
                    return Err(Issue::Malformed);
                }
            }
            (Source::Sysmon, 8 | 10) => {
                let context = self.cross.as_ref().ok_or(Issue::Failed)?;
                let fields = self.scratch.render(context, record, CROSS.len())?;
                if !title(fields.string(0)?, self.names)? {
                    return Ok(None);
                }
                event.subject = Subject::Game;
                event.process = fields.unique_guid(1, 2)?;
                event.actor = fields.unique_guid(3, 4)?;
            }
            (Source::CodeIntegrity, 3076 | 3077) => {
                let fields = self.scratch.render(&self.image, record, DECISION.len())?;
                if !title(requester(fields.string(0)?, fields.string(1)?)?, self.names)? {
                    return Ok(None);
                }
                event.subject = Subject::Game;
                // Only a matching requester warrants reading this optional field.
                if event.version == 5
                    && let Some(ctx) = &self.flat
                    && let Some(digest) = self
                        .scratch
                        .render(ctx, record, FLAT_FIELD.len())?
                        .flat_sha256(0)?
                {
                    self.policy_comparable += 1;
                    if self.compare.selected == Some(digest) {
                        event.sha256 = Some(digest)
                    }
                }
            }
            (Source::CodeIntegrity, 3089) => {
                if event.activity.is_none() {
                    return Ok(None);
                }
            }
            _ => return Err(Issue::Unsupported),
        }
        Ok(Some(event))
    }

    fn finish(self, batch: &mut Batch) {
        self.ids.finish(batch);
        if batch.source == Source::CodeIntegrity {
            retain_related(&mut batch.events);
        }
        batch.starts_seen = self.starts_seen;
        batch.comparable = self.comparable;
        batch.image_comparable = self.image_comparable;
        batch.driver_comparable = self.driver_comparable;
        batch.policy_comparable = self.policy_comparable;
    }
}

fn retain_related(events: &mut Vec<Event>) {
    let decisions: BTreeSet<_> = events
        .iter()
        .filter(|e| matches!(e.id, 3076 | 3077))
        .filter_map(|e| e.activity)
        .collect();
    events.retain(|e| {
        e.id != 3089
            || e.activity
                .is_some_and(|id| id != 0 && decisions.contains(&id))
    });
}

fn walk(
    channel: Channel,
    window: Window,
    cap: usize,
    budget: &Budget,
    examined: &mut usize,
    mut visit: impl FnMut(EVT_HANDLE) -> Result<(), Issue>,
) -> Result<(), Issue> {
    budget.check()?;
    if *examined >= cap {
        return Err(Issue::Truncated);
    }
    let query = open(channel, window)?;
    let mut incomplete = None;
    let mut retries = 2;
    while *examined < cap {
        budget.check()?;
        let mut page = Page([0; BATCH]);
        let mut returned = 0;
        let count = BATCH.min(cap - *examined) as u32;
        // SAFETY: initialized storage for at most count event handles. EvtNext
        // remains on this worker thread and the Page closes every returned handle.
        if unsafe { EvtNext(query.0, count, page.0.as_mut_ptr(), 250, 0, &mut returned) } == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_TIMEOUT && returned == 0 && retries > 0 {
                retries -= 1;
                continue;
            }
            return if code == ERROR_NO_MORE_ITEMS {
                budget.check().and(incomplete.map_or(Ok(()), Err))
            } else {
                Err(issue(code))
            };
        }
        if returned == 0 || returned > count {
            return Err(Issue::Malformed);
        }
        for &h in &page.0[..returned as usize] {
            budget.check()?;
            if h == 0 {
                return Err(Issue::Malformed);
            }
            *examined += 1;
            match visit(h) {
                Ok(()) => (),
                Err(err @ (Issue::Malformed | Issue::TooLarge | Issue::Unsupported)) => {
                    incomplete.get_or_insert(err);
                }
                Err(err) => return Err(err),
            }
        }
    }
    // Do not fetch a further event to see whether the source ended exactly here.
    Err(Issue::Truncated)
}

pub fn query(
    source: Source,
    window: Window,
    names: &[&str],
    restricted: &[[u8; 32]],
    compare: Compare,
    cap: usize,
    budget: &Budget,
) -> Batch {
    let mut batch = Batch::empty(source);
    if !valid_names(names)
        || compare.selected == Some([0; 32])
        || source != Source::Sysmon && compare.second
    {
        batch.issue = Some(Issue::Unsupported);
        return batch;
    }
    let mut projection = None;
    let channels = if compare.second {
        vec![Channel::StartsOnly]
    } else if source == Source::Sysmon {
        vec![Channel::Title(source), Channel::SysmonContext]
    } else {
        vec![Channel::Title(source)]
    };
    for channel in channels {
        if let Err(error) = walk(
            channel,
            window,
            cap.min(MAX_RECORDS),
            budget,
            &mut batch.examined,
            |h| {
                if projection.is_none() {
                    projection = Some(Projection::new(source, names, restricted, compare)?);
                }
                if let Some(event) = projection
                    .as_mut()
                    .ok_or(Issue::Failed)?
                    .project(h, source, window)?
                {
                    batch.events.push(event);
                }
                Ok(())
            },
        ) {
            batch.issue.get_or_insert(error);
            if !matches!(
                error,
                Issue::Malformed | Issue::Unsupported | Issue::TooLarge
            ) {
                break;
            }
        }
    }
    if let Some(p) = projection {
        p.finish(&mut batch);
    }
    batch
}

// The synthetic input is a queue of typed values in process memory. Only
// EvtCreateRenderContext is used. The simulator does not open event channels.
#[cfg(any(test, feature = "ui-harness"))]
pub(crate) fn simulated_batch(
    source: Source,
    window: Window,
    names: &[&str],
    compare: Compare,
) -> Result<Batch, Issue> {
    use values::Cell::*;
    let mut p = Projection::new(source, names, crate::indicators::hashes(), compare)?;
    let mut b = Batch::empty(source);
    let game = || Text(format!("C:\\QA-PRIVATE\\{}", names[0]));
    let hash = |x: &str| Text(format!("SHA256={}", x.repeat(32)));
    let mut add =
        |id, version, offset: i64, activity, fields: Vec<values::Cell>| -> Result<(), Issue> {
            b.examined += 1;
            let at = (window.start + offset).min(window.end - 1);
            p.scratch.push(vec![
                Number(id),
                Number(version),
                Number(b.examined as u64),
                Time(at),
                activity,
            ]);
            if !fields.is_empty() {
                p.scratch.push(fields);
            }
            if id == 3076 && compare.selected.is_some() {
                p.scratch.push(vec![Flat([0xa5; 32])]);
            }
            if let Some(e) = p.project(0, source, window)? {
                b.events.push(e);
            }
            Ok(())
        };
    if source == Source::CodeIntegrity {
        add(3089, 2, 5, Guid(40), vec![])?;
        add(3076, 5, 3, Guid(40), vec![game(), Missing])?;
        add(3089, 3, 6, Guid(40), vec![])?;
        add(3089, 3, 6, Guid(41), vec![])?;
        add(
            3077,
            5,
            6,
            Guid(42),
            vec![Text("C:\\QA-PRIVATE\\stream.exe".into()), Missing],
        )?;
    } else if compare.second {
        for n in 0..31 {
            let data = match n {
                0 => hash("a5"),
                1 | 2 => Text("SHA1=unusable".into()),
                _ => hash("cc"),
            };
            add(1, 5, n, Missing, vec![Guid(90 + n as u128), data])?;
        }
    } else {
        add(1, 5, 1, Missing, vec![game(), Guid(10), hash("cc")])?;
        add(
            1,
            5,
            2,
            Missing,
            vec![
                Text("C:\\QA-PRIVATE\\sample.exe".into()),
                Guid(30),
                hash("a5"),
            ],
        )?;
        add(
            1,
            5,
            2,
            Missing,
            vec![
                Text("C:\\QA-PRIVATE\\chat.exe".into()),
                Guid(40),
                Text("not-a-hash".into()),
            ],
        )?;
        add(
            8,
            2,
            5,
            Missing,
            vec![game(), Guid(10), Missing, Guid(30), Missing],
        )?;
        add(
            6,
            4,
            7,
            Missing,
            if compare.selected.is_some() {
                vec![hash("bb")]
            } else {
                vec![]
            },
        )?;
        add(5, 3, 12, Missing, vec![game(), Guid(10)])?;
        // High-volume records can arrive out of order.
        add(
            10,
            3,
            3,
            Missing,
            vec![game(), Missing, Guid(10), Missing, Guid(30)],
        )?;
        let mut loaded = vec![game(), Guid(10)];
        if compare.selected.is_some() {
            loaded.push(hash("dd"));
        }
        add(7, 3, 4, Missing, loaded)?;
    }
    p.finish(&mut b);
    Ok(b)
}
#[cfg(feature = "ui-harness")]
pub(crate) fn simulated_alerts(w: Window) -> Result<defender::DefenderSummary, Issue> {
    defender::simulate(w)
}

#[cfg(test)]
#[path = "native_test.rs"]
mod native_test;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn discarded_starts_cannot_hide_a_conflict_from_either_pc_role() {
        use crate::checks::{Observation, Value};
        use values::Cell::*;
        let w = Window {
            start: 100,
            end: 200,
        };
        let table = crate::indicators::hashes();
        let selected = Some(table[0]);
        let hex = table[0]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        for (second, reverse) in [(true, true), (true, false), (false, true), (false, false)] {
            // Collision on record number alone or on process GUID alone.
            // Combine a matching start with an unrelated, unhashable start.
            for (record, guid) in [(8, 100), (9, 200), (8, 200)] {
                let mut p = Projection::new(
                    Source::Sysmon,
                    &["cod.exe"],
                    table,
                    Compare { selected, second },
                )
                .unwrap();
                let mut b = Batch::empty(Source::Sysmon);
                for relevant in [reverse, !reverse] {
                    let (number, process, data) = if relevant {
                        (8, 200, Text(format!("SHA256={hex}")))
                    } else {
                        (record, guid, Missing)
                    };
                    p.scratch.push(vec![
                        Number(1),
                        Number(5),
                        Number(number),
                        Time(102),
                        Missing,
                    ]);
                    let mut payload = vec![Guid(process), data];
                    if !second {
                        payload.insert(0, Text("unrelated.exe".into()));
                    }
                    p.scratch.push(payload);
                    b.examined += 1;
                    let result = p.project(0, b.source, w).unwrap();
                    assert_eq!(result.is_some(), relevant);
                    b.events.extend(result);
                }
                if !second {
                    // The actor is ambiguous. This thread must not survive.
                    p.scratch
                        .push(vec![Number(8), Number(2), Number(17), Time(108), Missing]);
                    p.scratch.push(vec![
                        Text("cod.exe".into()),
                        Guid(405),
                        Missing,
                        Guid(200),
                        Missing,
                    ]);
                    b.examined += 1;
                    b.events.push(p.project(0, b.source, w).unwrap().unwrap());
                }
                p.finish(&mut b);
                assert!(b.events.is_empty());
                assert_eq!(b.issue, Some(Issue::Malformed));
                let out = Observation::journal_for(&b, w, selected, second);
                let Value::Activity(a) = out.value else {
                    panic!("expected source summary")
                };
                assert!(a.indicator.is_none());
                assert_eq!((a.links.file_starts, a.threads), (0, 0));
                assert_eq!(
                    crate::receipt::decode(&crate::receipt::encode(&out), Some(w)),
                    Some(out)
                );
            }
        }
    }

    #[test]
    fn dropped_policy_row_conflict_removes_only_its_own_decision_and_details() {
        use values::Cell::*;
        let w = Window {
            start: 100,
            end: 200,
        };
        for reverse in [true, false] {
            let mut p =
                Projection::new(Source::CodeIntegrity, &["cod.exe"], &[], Compare::default())
                    .unwrap();
            let mut b = Batch::empty(Source::CodeIntegrity);
            for (record, id, activity, game) in [
                (1, 3077, 13, reverse),
                (2, 3089, 13, true),
                (3, 3076, 24, true),
                (1, 3077, 13, !reverse),
            ] {
                p.scratch.push(vec![
                    Number(id),
                    Number(if id == 3089 { 3 } else { 5 }),
                    Number(record),
                    Time(109),
                    Guid(activity),
                ]);
                if id != 3089 {
                    p.scratch.push(vec![
                        Text(if game { "cod.exe" } else { "ordinary.exe" }.into()),
                        Missing,
                    ]);
                }
                b.examined += 1;
                b.events.extend(p.project(0, b.source, w).unwrap());
            }
            p.finish(&mut b);
            assert_eq!(b.issue, Some(Issue::Malformed));
            assert_eq!(b.events.len(), 1);
            assert_eq!(b.events[0].id, 3076);
        }
    }

    #[test]
    fn native_field_layout_with_synthetic_values_has_no_private_tails() {
        use crate::checks::{Observation, Value};
        let w = Window {
            start: 1024,
            end: 3400,
        };
        for (hash, totals) in [
            (0xa5, (1, 1, 1, 0, 0)),
            (0xbb, (0, 0, 0, 0, 1)),
            (0xdd, (0, 0, 0, 1, 0)),
            (0xab, (0, 0, 0, 0, 0)),
        ] {
            let selected = Some([hash; 32]);
            let b = simulated_batch(
                Source::Sysmon,
                w,
                &["cod.exe"],
                Compare {
                    selected,
                    second: false,
                },
            )
            .unwrap();
            assert_eq!(
                (
                    b.examined,
                    b.starts_seen,
                    b.comparable,
                    b.driver_comparable,
                    b.image_comparable
                ),
                (8, 3, 2, 1, 1)
            );
            let o = Observation::journal_for(&b, w, selected, false);
            let Value::Activity(a) = o.value else {
                panic!("expected activity")
            };
            let l = a.links;
            assert_eq!(
                (
                    l.file_starts,
                    l.file_opens,
                    l.file_threads,
                    l.file_modules,
                    l.file_drivers
                ),
                totals
            );
            assert_eq!(l.chains, 1);
            assert_eq!(
                crate::receipt::decode(&crate::receipt::encode(&o), Some(w)),
                Some(o)
            );
            assert!(!o.context().contains("QA-PRIVATE"));
        }
        let b =
            simulated_batch(Source::CodeIntegrity, w, &["cod.exe"], Compare::default()).unwrap();
        assert_eq!(
            Observation::journal(&b, w).value,
            Value::Decisions {
                audits: 1,
                blocks: 0,
                details: 2,
                links: Default::default(),
            }
        );
        for (hash, hits) in [(0xa5, 1), (0xbb, 0)] {
            let selected = Some([hash; 32]);
            let batch = simulated_batch(
                Source::CodeIntegrity,
                w,
                &["cod.exe"],
                Compare {
                    selected,
                    second: false,
                },
            )
            .unwrap();
            let Value::Decisions { links, .. } =
                Observation::journal_for(&batch, w, selected, false).value
            else {
                panic!()
            };
            assert_eq!(
                (links.comparable, links.file_audits, links.file_blocks),
                (1, hits, 0)
            );
        }
        let b = simulated_batch(
            Source::Sysmon,
            w,
            &["cod.exe"],
            Compare {
                selected: Some([0xa5; 32]),
                second: true,
            },
        )
        .unwrap();
        assert_eq!(
            (b.examined, b.starts_seen, b.comparable, b.events.len()),
            (31, 31, 29, 1)
        );
    }

    #[test]
    fn schema_versions_and_ci_aliases_are_explicit() {
        for (source, id, v) in [
            (Source::Sysmon, 1, 5),
            (Source::Sysmon, 10, 3),
            (Source::CodeIntegrity, 3077, 5),
            (Source::CodeIntegrity, 3089, 3),
        ] {
            assert!(supported(source, id, v));
            assert!(!supported(source, id, 99));
        }
        let path: Vec<_> = r"C:\Games\cod.exe".encode_utf16().collect();
        for found in [
            requester(None, Some(&path)),
            requester(Some(&path), None),
            requester(Some(&path), Some(&path)),
        ] {
            assert_eq!(title(found.unwrap(), &["cod.exe"]), Ok(true));
        }
        assert_eq!(requester(Some(&path), Some(&[8])), Err(Issue::Malformed));
        let row = format!("SHA256={}", "9a".repeat(32))
            .encode_utf16()
            .collect::<Vec<_>>();
        assert_eq!(usable_sha256(&row), Some([0x9a; 32]));
        assert_eq!(restricted_hash(&row, &[[1; 32]]), None);
    }

    #[test]
    fn source_filters_are_fixed_and_time_bounded() {
        let window = Window { start: 1, end: 75 };
        let (_, driver) = scoped_query(Channel::DriverRule, window).unwrap();
        assert!(driver.contains("EventID=1121 or EventID=1122"));
        for id in crate::catalog::driver_ids() {
            assert!(driver.contains(&format!("Data[@Name='ID']='{id}'")))
        }
        let (_, second) = scoped_query(Channel::StartsOnly, window).unwrap();
        assert!(second.contains("and (EventID=1) and"));
        assert_eq!(second.matches("EventID=").count(), 1);
        let (_, filtered) = scoped_query(Channel::SysmonContext, window).unwrap();
        assert!(filtered.contains("EventID=7 or EventID=10"));
        assert!(!filtered.contains("EventID=25"));
        assert!(SYS_IDS.iter().all(|id| !CONTEXT_IDS.contains(id)));
        for (source, provider, wanted, other) in [
            (
                Channel::Defender(&crate::catalog::LABELS[..3]),
                "Microsoft-Windows-Windows Defender",
                "EventID=1116",
                "EventID=3076",
            ),
            (
                Channel::Title(Source::Sysmon),
                "Microsoft-Windows-Sysmon",
                "EventID=25",
                "EventID=1117",
            ),
            (
                Channel::Title(Source::CodeIntegrity),
                "Microsoft-Windows-CodeIntegrity",
                "EventID=3076",
                "EventID=255",
            ),
        ] {
            let (_, query) = scoped_query(source, window).unwrap();
            assert!(query.contains(provider) && query.contains(wanted) && !query.contains(other));
            assert!(query.contains("@SystemTime >= '1970-01-01T00:00:01.0000000Z'"));
            assert!(query.contains("@SystemTime < '1970-01-01T00:01:15.0000000Z'"));
            assert_eq!(
                query.contains("Data[@Name='Threat Name']='PUA:Win32/GameCheat'"),
                wanted == "EventID=1116"
            );
        }
        for group in crate::catalog::LABELS.chunks(3) {
            let (_, q) = scoped_query(Channel::Defender(group), window).unwrap();
            assert_eq!(q.matches("Data[@Name='Threat Name']").count(), group.len());
            for &(name, _) in group {
                assert!(q.contains(&format!("='{name}'")));
            }
        }
        for window in [
            Window {
                start: 0,
                end: crate::calendar::MAX_WINDOW + 1,
            },
            Window { start: 1, end: 1 },
            Window {
                start: i64::MIN,
                end: i64::MAX,
            },
        ] {
            assert!(scoped_query(Channel::Defender(&crate::catalog::LABELS[..3]), window).is_err());
        }
    }

    #[test]
    fn exact_reference_trumps_title_and_renaming() {
        let digest = [0xa7; 32];
        let hashes: Vec<_> = format!("MD5=deadbeef,SHA256={},IMPHASH=abc", "a7".repeat(32))
            .encode_utf16()
            .collect();
        let hit = restricted_hash(&hashes, &[digest]);
        assert_eq!(hit, Some(digest));
        for name in ["title.exe", "changed.exe"] {
            let path: Vec<_> = format!("C:\\NotExported\\{name}").encode_utf16().collect();
            assert_eq!(
                classify(Some(&path), &["title.exe"], hit),
                Ok(Some(Subject::Restricted))
            );
        }
        let candidate: Vec<_> = r"C:\Games\TITLE.EXE".encode_utf16().collect();
        assert_eq!(
            classify(Some(&candidate), &["title.exe"], None),
            Ok(Some(Subject::Game))
        );
        assert_eq!(classify(Some(&candidate), &["other.exe"], None), Ok(None));
    }

    #[test]
    fn malformed_duplicate_or_wrong_digest_type_never_matches() {
        let hex = "0a".repeat(32);
        for s in [
            format!("SHA1={hex}"),
            format!("SHA256={hex},SHA256={hex}"),
            format!("SHA256=+a{}", &hex[2..]),
            format!("SHA256={hex}0"),
            format!("SHA256={}", "0a".repeat(31)),
            format!("SHA256={}", "ff".repeat(32)),
            format!("SHA256Flat={hex}"),
            format!("SHA256={}", "00".repeat(32)),
        ] {
            assert_eq!(
                restricted_hash(&s.encode_utf16().collect::<Vec<_>>(), &[[10; 32], [0; 32]]),
                None
            );
        }
    }

    #[test]
    fn only_matching_ci_signature_metadata_survives() {
        let event = |id, activity| Event {
            id,
            activity,
            at: 100,
            record: 100,
            version: 0,
            subject: if id == 3089 {
                Subject::Unknown
            } else {
                Subject::Game
            },
            actor: None,
            process: None,
            sha256: None,
        };
        let mut data = vec![
            event(3089, Some(44)),
            event(3089, Some(45)),
            event(3089, None),
            event(3076, Some(44)),
        ];
        retain_related(&mut data);
        assert_eq!(data, vec![event(3089, Some(44)), event(3076, Some(44))]);
    }

    #[test]
    fn cancelled_before_channel_or_snapshot_open() {
        let b = Budget::new(Duration::from_secs(5));
        b.cancel();
        let window = Window { start: 1, end: 2 };
        let batch = query(
            Source::Sysmon,
            window,
            &["example.exe"],
            &[],
            Compare::default(),
            1,
            &b,
        );
        assert_eq!(batch.examined, 0);
        assert_eq!(batch.issue, Some(Issue::Cancelled));
        assert!(!batch.coverage_known);
        assert_eq!(
            defender::gaming_alerts(window, 1, &b).issue,
            Some(Issue::Cancelled)
        );
        assert_eq!(
            super::super::game_running(&["example.exe"], &b),
            Err(Issue::Cancelled)
        );
    }
}
