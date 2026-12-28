//! Separately selected, exact-name Defender signals. No paths, accounts,
//! process details, resource names, messages or unrelated security history.
//! Filter by precise threat name or ASR rule ID and check again after projection.
//! https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=PUA%3AWin32%2FGameCheat
//! https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
use super::{
    Channel, Handle,
    values::{self, Buffer, unix_seconds},
    walk,
};
use crate::catalog;
use crate::model::{Budget, DriverSignals, Issue, MAX_RECORDS, Window};
use std::collections::BTreeMap;
use windows_sys::core::{PCWSTR, w};

#[cfg(test)]
const LABEL: &str = catalog::LABELS[0].0;
const FIELDS: &[PCWSTR] = &[
    w!("Event/System/EventID"),
    w!("Event/System/TimeCreated/@SystemTime"),
    w!("Event/EventData/Data[@Name='Threat Name']"),
    w!("Event/EventData/Data[@Name='Detection ID']"),
    w!("Event/System/Version"),
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DefenderSummary {
    pub examined: usize,
    pub alerts: usize,
    pub labels: u16,
    pub drivers: DriverSignals,
    /// Distinct detections with a same-ID 1117 at or after the 1116.
    /// The action can be Allow. This never asserts successful remediation.
    pub responses: usize,
    /// Earliest 1116 event creation time in Unix seconds.
    pub first: Option<i64>,
    pub issue: Option<Issue>,
}

#[derive(Default)]
struct Timeline {
    label: u16,
    conflict: bool,
    first_alert: Option<u64>,
    last_response: Option<u64>,
}

#[derive(Default)]
struct Detections(BTreeMap<u128, Timeline>);
impl Detections {
    fn project(&mut self, window: Window, row: values::Row<'_>) -> Result<(), Issue> {
        if row.number(4)? != 0 {
            return Err(Issue::Unsupported);
        }
        self.observe(
            window,
            row.number(0)?,
            row.timestamp(1)?,
            row.string(2)?.ok_or(Issue::Malformed)?,
            row.guid(3)?,
        )
    }
    fn observe(
        &mut self,
        window: Window,
        event: u64,
        ticks: u64,
        name: &[u16],
        detection: Option<u128>,
    ) -> Result<(), Issue> {
        let Some(bit) = catalog::matching(name) else {
            return Ok(());
        };
        if !(window.start..window.end).contains(&unix_seconds(ticks)) {
            return Err(Issue::Malformed);
        }
        let key = detection.filter(|&id| id != 0).ok_or(Issue::Malformed)?;
        if !matches!(event, 1116 | 1117) {
            return Err(Issue::Unsupported);
        }
        let history = self.0.entry(key).or_default();
        if history.conflict || history.label != 0 && history.label != bit {
            history.conflict = true;
            return Err(Issue::Malformed);
        }
        history.label = bit;
        match event {
            1116 => {
                history.first_alert = Some(history.first_alert.map_or(ticks, |old| old.min(ticks)))
            }
            1117 => {
                history.last_response =
                    Some(history.last_response.map_or(ticks, |old| old.max(ticks)))
            }
            _ => return Err(Issue::Unsupported),
        }
        Ok(())
    }

    fn summarize(self, examined: usize, issue: Option<Issue>) -> DefenderSummary {
        let mut result = DefenderSummary {
            examined,
            issue,
            ..Default::default()
        };
        for entry in self.0.into_values() {
            if entry.conflict {
                result.issue.get_or_insert(Issue::Malformed);
                continue;
            }
            if let Some(ticks) = entry.first_alert {
                result.labels |= entry.label;
                let when = unix_seconds(ticks);
                result.first = Some(result.first.map_or(when, |old| old.min(when)));
                result.alerts += 1;
                if entry.last_response.is_some_and(|t| t >= ticks) {
                    result.responses += 1;
                }
            }
        }
        result
    }
}

const DRIVER_FIELDS: &[PCWSTR] = &[
    w!("Event/System/EventID"),
    w!("Event/System/TimeCreated/@SystemTime"),
    w!("Event/EventData/Data[@Name='ID']"),
    w!("Event/System/EventRecordID"),
    w!("Event/System/Version"),
];

#[derive(Default)]
struct DriverRows(BTreeMap<u64, Option<(u64, u64)>>);
impl DriverRows {
    fn project(&mut self, window: Window, row: values::Row<'_>) -> Result<(), Issue> {
        if row.number(4)? != 0 {
            return Err(Issue::Unsupported);
        }
        self.observe(
            window,
            row.number(0)?,
            row.timestamp(1)?,
            row.string(2)?.ok_or(Issue::Malformed)?,
            row.number(3)?,
        )
    }
    fn observe(
        &mut self,
        window: Window,
        event: u64,
        ticks: u64,
        id: &[u16],
        record: u64,
    ) -> Result<(), Issue> {
        if !catalog::driver_ids()
            .iter()
            .any(|name| id.iter().copied().eq(name.encode_utf16()))
        {
            return Ok(());
        }
        if record == 0 || !window.contains(unix_seconds(ticks)) {
            return Err(Issue::Malformed);
        }
        if !matches!(event, 1121 | 1122) {
            return Err(Issue::Unsupported);
        }
        let fact = Some((event, ticks));
        let slot = self.0.entry(record).or_insert(fact);
        if *slot != fact {
            *slot = None;
            return Err(Issue::Malformed);
        }
        Ok(())
    }
    fn summary(self) -> DriverSignals {
        let mut d = DriverSignals::default();
        for (id, at) in self.0.into_values().flatten() {
            d.blocks += u32::from(id == 1121);
            d.audits += u32::from(id == 1122);
            let t = unix_seconds(at);
            d.first = Some(d.first.map_or(t, |first| first.min(t)));
        }
        d
    }
}

/// Reads only previously recorded events within the selected interval.
/// These machine-level alerts do not establish that a game or tool ran.
pub fn gaming_alerts(window: Window, cap: usize, budget: &Budget) -> DefenderSummary {
    let mut events = Detections::default();
    let mut examined = 0;
    let mut context = None;
    let mut scratch = Buffer::new();
    // Small groups keep XPath complexity bounded. The record counter, time
    // budget and detection-ID namespace span all of them.
    let mut gap = None;
    for group in catalog::LABELS.chunks(3) {
        let result = walk(
            Channel::Defender(group),
            window,
            cap.min(MAX_RECORDS),
            budget,
            &mut examined,
            |record| {
                if context.is_none() {
                    context = Some(Handle::context(FIELDS)?);
                }
                let values =
                    scratch.render(context.as_ref().ok_or(Issue::Failed)?, record, FIELDS.len())?;
                events.project(window, values)
            },
        );
        if let Err(error) = result {
            gap.get_or_insert(error);
            if !matches!(
                error,
                Issue::Malformed | Issue::TooLarge | Issue::Unsupported
            ) {
                break;
            }
        }
    }
    let mut rows = DriverRows::default();
    if matches!(
        gap,
        None | Some(Issue::Malformed | Issue::TooLarge | Issue::Unsupported)
    ) {
        let mut driver = None;
        if let Err(issue) = walk(
            Channel::DriverRule,
            window,
            cap.min(MAX_RECORDS),
            budget,
            &mut examined,
            |record| {
                if driver.is_none() {
                    driver = Some(Handle::context(DRIVER_FIELDS)?)
                }
                let row = scratch.render(
                    driver.as_ref().ok_or(Issue::Failed)?,
                    record,
                    DRIVER_FIELDS.len(),
                )?;
                rows.project(window, row)
            },
        ) {
            gap.get_or_insert(issue);
        }
    }
    let mut summary = events.summarize(examined, gap);
    summary.drivers = rows.summary();
    summary
}

#[cfg(any(test, feature = "ui-harness"))]
pub(super) fn simulate(window: Window) -> Result<DefenderSummary, Issue> {
    use values::Cell::*;
    let mut data = Detections::default();
    let mut buf = Buffer::new();
    let alerts = Handle::context(FIELDS)?;
    let rule = Handle::context(DRIVER_FIELDS)?;
    let logged = (window.start + 4).min(window.end - 1);
    for (index, id) in [1116, 1117, 1116].into_iter().enumerate() {
        let label = if index == 2 {
            "Unrelated:QA-PRIVATE"
        } else {
            catalog::LABELS[13].0
        };
        buf.push(vec![
            Number(id),
            Time(logged),
            Text(label.into()),
            Text("{00112233-4455-6677-8899-aabbccddeeff}".into()),
            Number(0),
        ]);
        data.project(window, buf.render(&alerts, 0, FIELDS.len())?)?;
    }
    let mut driver = DriverRows::default();
    buf.push(vec![
        Number(1122),
        Time(logged),
        Text(catalog::DRIVER_RULE.to_uppercase()),
        Number(75),
        Number(0),
    ]);
    driver.project(window, buf.render(&rule, 0, DRIVER_FIELDS.len())?)?;
    let mut result = data.summarize(4, None);
    result.drivers = driver.summary();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Window = Window {
        start: 100,
        end: 130,
    };
    const T: u64 = (11_644_473_600 + 100) * 10_000_000;

    #[test]
    fn native_value_projection_handles_only_exact_records() {
        let d = simulate(WINDOW).unwrap();
        assert_eq!(
            (d.alerts, d.responses, d.labels, d.first),
            (1, 1, 1 << 13, Some(104))
        );
        assert_eq!(d.drivers.audits, 1);
    }

    #[test]
    fn driver_blocks_audits_and_unrelated_rules_stay_separate() {
        let mut rows = DriverRows::default();
        let names = catalog::driver_ids().map(|s| s.encode_utf16().collect::<Vec<_>>());
        for i in [1, 1, 2, 3, 4, 5] {
            let id = if i % 2 == 0 { 1122 } else { 1121 };
            rows.observe(WINDOW, id, T + 10_000_000 * i, &names[(i % 4) as usize], i)
                .unwrap();
        }
        assert_eq!(
            rows.observe(WINDOW, 1122, T, &names[0], 5),
            Err(Issue::Malformed)
        );
        assert_eq!(
            rows.observe(WINDOW, 1121, T - 1, &names[0], 6),
            Err(Issue::Malformed)
        );
        assert_eq!(
            rows.observe(WINDOW, 1129, T, &names[0], 7),
            Err(Issue::Unsupported)
        );
        rows.observe(WINDOW, 1121, T, &[48; 36], 8).unwrap();
        assert_eq!(
            rows.summary(),
            DriverSignals {
                blocks: 2,
                audits: 2,
                first: Some(101)
            }
        );
    }

    #[test]
    fn requires_exact_name_detection_and_interval() {
        let mut data = Detections::default();
        let label: Vec<_> = LABEL.encode_utf16().collect();
        for other in [
            "PUA:Win32/GameCheat.abc",
            "PUA:Win32/GameHack2",
            "Other:Win32/GameCheat",
            "PUA:Win32/gamecheat",
        ] {
            data.observe(
                WINDOW,
                1116,
                T,
                &other.encode_utf16().collect::<Vec<_>>(),
                Some(1),
            )
            .unwrap();
        }
        assert_eq!(
            data.observe(WINDOW, 1116, T, &label, Some(0)),
            Err(Issue::Malformed)
        );
        assert_eq!(
            data.observe(WINDOW, 1116, T - 1, &label, Some(2)),
            Err(Issue::Malformed)
        );
        assert_eq!(
            data.observe(WINDOW, 1116, T + 300_000_000, &label, Some(3)),
            Err(Issue::Malformed)
        );
        assert_eq!(data.summarize(7, None).alerts, 0);
    }

    #[test]
    fn full_catalog_detects_distinct_ids_and_rejects_conflicts() {
        let mut data = Detections::default();
        for (i, (label, _)) in catalog::LABELS.iter().enumerate() {
            let name = label.encode_utf16().collect::<Vec<_>>();
            for event in [1117, 1116, 1116] {
                data.observe(
                    WINDOW,
                    event,
                    T + (event - 1116),
                    &name,
                    i.checked_add(1).map(|n| n as u128),
                )
                .unwrap();
            }
        }
        let all = data.summarize(catalog::LABELS.len() * 3, None);
        assert_eq!(all.labels, catalog::MASK);
        assert_eq!(all.alerts, catalog::LABELS.len());
        assert_eq!(all.responses, all.alerts);
        let mut bad = Detections::default();
        for (i, (name, _)) in catalog::LABELS.iter().enumerate().take(2) {
            let result = bad.observe(
                WINDOW,
                1116,
                T,
                &name.encode_utf16().collect::<Vec<_>>(),
                Some(88),
            );
            assert_eq!(
                result,
                if i == 0 {
                    Ok(())
                } else {
                    Err(Issue::Malformed)
                }
            );
        }
        let conflict = bad.summarize(2, None);
        assert_eq!(conflict.alerts, 0);
        assert_eq!(conflict.issue, Some(Issue::Malformed));
    }

    #[test]
    fn deduplicates_and_joins_only_same_or_later_action_records() {
        let mut data = Detections::default();
        let label: Vec<_> = LABEL.encode_utf16().collect();
        for (event, offset, id) in [
            (1117, 5, 1),
            (1116, 4, 1),
            (1116, 4, 1),
            (1117, 5, 1),
            (1117, 6, 2),
            (1116, 7, 2),
            (1117, 8, 3),
        ] {
            data.observe(WINDOW, event, T + offset, &label, Some(id))
                .unwrap();
        }
        assert_eq!(
            data.summarize(7, Some(Issue::Truncated)),
            DefenderSummary {
                examined: 7,
                alerts: 2,
                labels: 1,
                drivers: DriverSignals::default(),
                responses: 1,
                first: Some(100),
                issue: Some(Issue::Truncated)
            }
        );
    }
}
