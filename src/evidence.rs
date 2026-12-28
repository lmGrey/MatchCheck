//! Deterministic analysis of already filtered, in-memory event projections.
//! No local observation authenticates a match, a machine or the operator.

use crate::model::{Batch, Event, Issue, MAX_RECORDS, Source, Subject, Window};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

/// An execution restriction selected by the trusted profile, never by a report.
/// The caller must check profile provenance, event applicability, schema support
/// and expiry at review time. This module also checks the match interval.
#[derive(Clone, Copy)]
pub struct Rule {
    pub id: u32,
    pub version: u32,
    pub valid: Window,
    pub sha256: [u8; 32],
    pub approved: bool,
    /// These logs alone cannot provide independent corroboration.
    pub needs_confirmation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Exact {
    pub at: i64,
    pub rule_id: u32,
    pub version: u32,
}

/// Order also defines which reason gets the headline when several apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lead {
    AmbiguousExecution,
    NeedsConfirmation,
    ImageAlert,
    RemoteThread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gap {
    InvalidWindow,
    InvalidRule,
    SourceIssue,
    LimitExceeded,
    RecordConflict,
    Malformed,
    LoggingChanged,
    ClockUnknown,
    BoundaryUncertain,
    MissingIdentity,
    MissingLifetime,
    NoGameContext,
    UnknownCoverage,
}

/// Share-safe counts only. A 3089 detail can even describe an unsigned file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Assessment {
    pub starts: usize,
    pub exits: usize,
    pub driver_loads: usize,
    pub image_loads: usize,
    pub remote_threads: usize,
    pub process_opens: usize,
    pub image_alerts: usize,
    pub service_changes: usize,
    pub config_changes: usize,
    pub errors: usize,
    pub audits: usize,
    pub blocks: usize,
    pub signatures: usize,
    pub decisions_with_details: usize,
    pub duplicates: usize,
    pub gap: bool,
    pub gap_reason: Option<Gap>,
    pub lead: Option<Lead>,
    pub lead_at: Option<i64>,
    pub exact: Option<Exact>,
}

impl Assessment {
    fn missing(&mut self, reason: Gap) {
        self.gap = true;
        self.gap_reason = Some(self.gap_reason.map_or(reason, |old| old.min(reason)));
    }

    fn review(&mut self, reason: Lead, at: i64) {
        if self
            .lead
            .zip(self.lead_at)
            .is_none_or(|old| (reason, at) < old)
        {
            self.lead = Some(reason);
            self.lead_at = Some(at);
        }
    }
}

/// `clock_uncertainty` is a bound in whole seconds from independent alignment.
/// A source with unknown continuity can still provide observations for review.
pub fn assess(
    batch: &Batch,
    window: Window,
    rules: &[Rule],
    clock_uncertainty: Option<u32>,
) -> Assessment {
    let mut out = Assessment::default();
    if window.start >= window.end {
        out.missing(Gap::InvalidWindow);
        return out;
    }
    if batch.issue.is_some() {
        out.missing(Gap::SourceIssue);
        if batch.issue == Some(Issue::Cancelled) {
            return out;
        }
    }
    if batch.events.len() > MAX_RECORDS || batch.examined > MAX_RECORDS {
        out.missing(Gap::LimitExceeded);
        return out;
    }
    if batch.examined < batch.events.len() {
        out.missing(Gap::Malformed);
    }
    if !batch.coverage_known {
        out.missing(Gap::UnknownCoverage);
    }
    if clock_uncertainty.is_none() {
        out.missing(Gap::ClockUnknown);
    }

    // The adapter projects documented fields from a specific provider. Record
    // numbers are local to one channel. Drop both sides of a conflicting record.
    let mut unique = BTreeMap::new();
    for event in &batch.events {
        if !(window.start..window.end).contains(&event.at) {
            continue;
        }
        if event.record == 0 {
            out.missing(Gap::Malformed);
            continue;
        }
        let slot = unique.entry(event.record).or_insert(Some((event, 0usize)));
        match slot {
            Some((old, count)) if *old == event => *count += 1,
            _ => {
                *slot = None;
                out.missing(Gap::RecordConflict);
            }
        }
    }
    let mut events = Vec::with_capacity(unique.len());
    for (event, count) in unique.into_values().flatten() {
        out.duplicates += count - 1;
        events.push(event);
    }
    if let Some(seconds) = clock_uncertainty
        && events.iter().any(|e| !aligned(e.at, window, seconds))
    {
        out.missing(Gap::BoundaryUncertain);
    }
    match batch.source {
        Source::CodeIntegrity => app_control(&events, &mut out),
        Source::Sysmon => sysmon(&events, window, rules, clock_uncertainty, &mut out),
    }
    out
}

/// Analyse the reader's deduplicated, in-window view without copying the
/// batch or rebuilding its record index. There is no verified clock or
/// tournament rule set in the desktop workflow.
pub(crate) fn review_indexed(source: Source, events: &[&Event], window: Window) -> Assessment {
    debug_assert!(events.len() <= MAX_RECORDS);
    debug_assert!(
        events
            .iter()
            .all(|e| window.contains(e.at) && e.subject != Subject::Restricted)
    );
    let mut out = Assessment::default();
    out.missing(Gap::ClockUnknown);
    match source {
        Source::CodeIntegrity => app_control(events, &mut out),
        Source::Sysmon => sysmon(events, window, &[], None, &mut out),
    }
    out
}

fn aligned(at: i64, window: Window, seconds: u32) -> bool {
    let radius = i128::from(seconds);
    i128::from(at) - radius >= i128::from(window.start)
        && i128::from(at) + radius < i128::from(window.end)
}

fn app_control(events: &[&Event], out: &mut Assessment) {
    // One policy decision can have many signature records. 3089 is never a
    // second decision, a load observation or proof of a valid signature.
    let mut details = BTreeMap::<u128, usize>::new();
    let mut decisions = BTreeSet::new();
    for event in events {
        let activity = event.activity.filter(|&id| id != 0);
        match event.id {
            3076 | 3077 if event.subject == Subject::Game => {
                if event.id == 3076 {
                    out.audits += 1;
                } else {
                    out.blocks += 1;
                }
                if let Some(id) = activity {
                    decisions.insert(id);
                }
            }
            3089 => {
                if let Some(id) = activity {
                    *details.entry(id).or_default() += 1;
                }
            }
            3076 | 3077 => continue,
            _ => out.missing(Gap::Malformed),
        }
    }
    for id in decisions {
        if let Some(count) = details.get(&id) {
            out.decisions_with_details += 1;
            out.signatures += count;
        }
    }
}

#[derive(Default)]
struct Lifetime {
    start: Option<(i64, Subject)>,
    end: Option<(i64, Subject)>,
    ambiguous: bool,
}

impl Lifetime {
    fn active_at(&self, at: i64) -> bool {
        !self.ambiguous
            && self.start.is_some_and(|(start, subject)| {
                start <= at
                    && self
                        .end
                        .is_none_or(|(end, other)| at <= end && other == subject)
            })
    }

    fn covers(&self, event: &Event) -> bool {
        self.active_at(event.at)
            && self
                .start
                .is_some_and(|(_, subject)| subject == event.subject)
    }
}

fn sysmon(
    events: &[&Event],
    window: Window,
    rules: &[Rule],
    clock: Option<u32>,
    out: &mut Assessment,
) {
    // Index before joining. Provider delivery order need not be chronological.
    let mut lifetimes = BTreeMap::<u128, Lifetime>::new();
    for event in events {
        match event.id {
            1 | 5 if event.subject != Subject::Unknown => {
                let Some(id) = event.process.filter(|&id| id != 0) else {
                    out.missing(Gap::MissingIdentity);
                    continue;
                };
                let life = lifetimes.entry(id).or_default();
                if event.id == 1 {
                    out.starts += 1;
                    life.ambiguous |= life.start.replace((event.at, event.subject)).is_some();
                } else {
                    out.exits += 1;
                    life.ambiguous |= life.end.replace((event.at, event.subject)).is_some();
                }
            }
            4 => out.service_changes += 1,
            6 => out.driver_loads += 1,
            16 => out.config_changes += 1,
            255 => out.errors += 1,
            1 | 5 | 7 | 8 | 10 | 25 => (),
            _ => out.missing(Gap::Malformed),
        }
    }
    if out.errors + out.config_changes + out.service_changes > 0 {
        out.missing(Gap::LoggingChanged);
    }
    if lifetimes
        .values()
        .any(|life| life.start.is_none_or(|(at, _)| !life.active_at(at)))
    {
        out.missing(Gap::MissingLifetime);
    }
    if !lifetimes
        .values()
        .any(|life| !life.ambiguous && matches!(life.start, Some((_, Subject::Game))))
    {
        out.missing(Gap::NoGameContext);
    }

    // A failed integrity check on this log prevents a definitive execution
    // match. A gap in a DIFFERENT batch is independent and handled by the UI.
    let mut approved = BTreeMap::new();
    let mut ids = BTreeSet::new();
    if rules.len() > MAX_RECORDS {
        out.missing(Gap::LimitExceeded);
    } else {
        for rule in rules {
            if !rule.approved
                || rule.id == 0
                || rule.version == 0
                || rule.valid.start > window.start
                || rule.valid.end < window.end
                || rule.sha256 == [0; 32]
                || !ids.insert(rule.id)
                || approved.insert(rule.sha256, rule).is_some()
            {
                out.missing(Gap::InvalidRule);
                approved.clear();
                break;
            }
        }
    }
    for event in events {
        let linked = event
            .process
            .and_then(|id| lifetimes.get(&id))
            .is_some_and(|life| life.covers(event));
        match event.subject {
            Subject::Restricted if event.id == 1 => {
                let Some(hash) = event.sha256 else {
                    out.missing(Gap::MissingIdentity);
                    continue;
                };
                let Some(rule) = approved.get(&hash) else {
                    if rules.is_empty() {
                        out.missing(Gap::InvalidRule);
                    }
                    continue;
                };
                if !linked || !clock.is_some_and(|s| aligned(event.at, window, s)) {
                    out.review(Lead::AmbiguousExecution, event.at);
                } else if rule.needs_confirmation {
                    out.review(Lead::NeedsConfirmation, event.at);
                } else {
                    let exact = Exact {
                        at: event.at,
                        rule_id: rule.id,
                        version: rule.version,
                    };
                    out.exact = Some(out.exact.map_or(exact, |old| old.min(exact)));
                }
            }
            Subject::Game if matches!(event.id, 7 | 8 | 10 | 25) => {
                if !linked {
                    out.missing(Gap::MissingLifetime);
                    continue;
                }
                if matches!(event.id, 8 | 10) {
                    let Some(actor) = event
                        .actor
                        .filter(|&id| id != 0 && Some(id) != event.process)
                    else {
                        out.missing(Gap::MissingIdentity);
                        continue;
                    };
                    // Most unrelated actors have no projected lifespan. Never
                    // infer their identity, and reject contradictory timelines.
                    if lifetimes
                        .get(&actor)
                        .is_some_and(|life| !life.active_at(event.at))
                    {
                        out.missing(Gap::MissingLifetime);
                        continue;
                    }
                }
                match event.id {
                    7 => out.image_loads += 1,
                    8 => {
                        out.remote_threads += 1;
                        // Security and diagnostic tools may also start threads.
                        out.review(Lead::RemoteThread, event.at);
                    }
                    // Opening a handle does not establish a read or write.
                    10 => out.process_opens += 1,
                    25 => {
                        out.image_alerts += 1;
                        out.review(Lead::ImageAlert, event.at);
                    }
                    _ => unreachable!(),
                }
            }
            _ => (),
        }
    }
    if out.gap
        && let Some(candidate) = out.exact.take()
    {
        out.review(Lead::AmbiguousExecution, candidate.at);
    }
}
