//! Fixed, redacted observation vocabulary. Identifiers, raw events and chosen
//! paths never reach the renderer or the on-disk report.
use crate::{calendar, evidence, indicators, model::*};

/// Static Windows launch names. A match is a candidate only. No profile
/// authenticates product, store, build, game mode, user or play.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Game {
    #[default]
    Warzone,
    CounterStrike,
    Overwatch,
}
impl Game {
    pub const ALL: [Self; 3] = [Self::Warzone, Self::CounterStrike, Self::Overwatch];
    pub fn profile(self) -> &'static str {
        match self {
            Self::Warzone => "WZ-02",
            Self::CounterStrike => "CS2-02",
            Self::Overwatch => "OW-02",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Warzone => "Warzone",
            Self::CounterStrike => "Counter-Strike 2",
            Self::Overwatch => "Overwatch",
        }
    }
    pub fn filter(self) -> &'static [&'static str] {
        match self {
            Self::Warzone => &["cod.exe"],
            Self::CounterStrike => &["cs2.exe"],
            Self::Overwatch => &["Overwatch.exe"],
        }
    }
    pub fn lookup(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|g| g.profile() == s)
    }
}
pub const PAUSE_ON: &[&str] = &[
    "cod.exe",
    "bootstrapper.exe",
    "cod23-cod.exe",
    "cod24-cod.exe",
    "cod25-cod.exe",
    "cod26-cod.exe",
    "ModernWarfare.exe",
    "cs2.exe",
    "Overwatch.exe",
];
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const EXPIRY: &str = "28 Dec 2027 UTC";

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Mode {
    Setup,
    Match,
    Second,
    File,
}
impl Mode {
    pub fn timed(self) -> bool {
        matches!(self, Self::Match | Self::Second)
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Setup => "Setup only",
            Self::Match => "Match review",
            Self::Second => "Second PC",
            Self::File => "File only",
        }
    }
    pub fn limits(self) -> &'static str {
        match self {
            Self::Setup => {
                "Setup flags only. No gameplay or file history checked. No remote attestation."
            }
            Self::Second => {
                "Local second-PC logs only. No remote check, affiliation or device verification."
            }
            Self::Match => {
                "Local logs can be incomplete. No live memory, device, controller or identity verification."
            }
            Self::File => {
                "One selected file only. No proof of use, official game build or absence of other software."
            }
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Check {
    Firmware,
    Tpm,
    SecureBoot,
    Sysmon,
    Starts,
    Integrity,
    Defender,
    File,
}
impl Check {
    pub fn title(self) -> &'static str {
        match self {
            Self::Firmware => "Boot mode",
            Self::Tpm => "TPM version",
            Self::SecureBoot => "Secure Boot",
            Self::Sysmon => "Sysmon activity",
            Self::Starts => "Sysmon starts",
            Self::Integrity => "Code Integrity",
            Self::Defender => "Defender alerts",
            Self::File => "Selected file",
        }
    }
    pub fn is_log(self) -> bool {
        matches!(
            self,
            Self::Sysmon | Self::Starts | Self::Integrity | Self::Defender
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub game: Game,
    pub mode: Mode,
    pub window: Option<Window>,
    pub sysmon: bool,
    pub integrity: bool,
    pub defender: bool,
    pub file: bool,
}
impl Scope {
    pub fn checks(&self) -> Vec<Check> {
        let mut list = Vec::with_capacity(7);
        if matches!(self.mode, Mode::Setup | Mode::Match) {
            list.extend([Check::Firmware, Check::Tpm, Check::SecureBoot]);
        }
        if self.sysmon {
            list.push(if self.mode == Mode::Second {
                Check::Starts
            } else {
                Check::Sysmon
            });
        }
        if self.integrity {
            list.push(Check::Integrity);
        }
        if self.defender {
            list.push(Check::Defender);
        }
        if self.file {
            list.push(Check::File);
        }
        list
    }
    pub fn validate(&self, now: i64) -> bool {
        let logs = self.sysmon || self.integrity || self.defender;
        match self.mode {
            Mode::Setup => !logs && self.window.is_none() && !self.file,
            Mode::File => !logs && self.window.is_none() && self.file,
            Mode::Second => !self.integrity && logs && self.window.is_some_and(|w| w.validate(now)),
            Mode::Match => logs && self.window.is_some_and(|w| w.validate(now)),
        }
    }
    pub fn excluded(&self) -> String {
        if !self.mode.timed() {
            return self.mode.limits().to_owned();
        }
        let mut excluded = Vec::new();
        if !self.sysmon {
            excluded.push("Sysmon");
        }
        if !self.integrity && self.mode == Mode::Match {
            excluded.push("Code Integrity");
        }
        if !self.defender {
            excluded.push("Defender");
        }
        if !self.file {
            excluded.push("file");
        }
        let prefix = if excluded.is_empty() {
            String::new()
        } else {
            format!("Skipped: {}. ", excluded.join(", "))
        };
        if self.mode == Mode::Second {
            return format!(
                "{prefix}Local logs only. No proof of a link to another PC, device or player."
            );
        }
        format!(
            "{prefix}Log continuity unknown. Live memory, devices and external aids unverified."
        )
    }
}

pub fn valid_code(s: &str) -> bool {
    s.len() == 6
        && s.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct Activity {
    pub links: crate::links::Links,
    pub starts_seen: u32,
    pub comparable: u32,
    pub starts: u32,
    pub exits: u32,
    pub opens: u32,
    pub images: u32,
    pub drivers: u32,
    pub threads: u32,
    pub alerts: u32,
    pub disruptions: u32,
    /// Time of a supported, correlated lead only.
    pub lead_time: Option<i64>,
    /// Number of unjoined records that cannot be attributed to the match.
    pub unlinked: u32,
    /// A matching, publisher-documented security indicator in a local start event.
    /// Does not assert that it was active during the independently timed match.
    pub indicator: Option<(u16, i64)>,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Value {
    Unavailable,
    Firmware(Firmware),
    Tpm(Tpm),
    Secure(bool),
    Activity(Activity),
    Decisions {
        links: PolicyLinks,
        audits: u32,
        blocks: u32,
        details: u32,
    },
    Defender {
        alerts: u32,
        responses: u32,
        labels: u16,
        drivers: DriverSignals,
        first: Option<i64>,
    },
    Binary {
        signature: Signature,
        indicator: Option<u16>,
    },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Observation {
    pub check: Check,
    pub value: Value,
    /// Error independent of a partially useful result.
    pub issue: Option<Issue>,
    pub examined: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Green,
    Incomplete,
    Review,
    Red,
}
impl Outcome {
    pub fn headline(self) -> &'static str {
        match self {
            Self::Green => "No flags in checked scope",
            Self::Incomplete => "Incomplete coverage",
            Self::Review => "Review needed",
            Self::Red => "Security fingerprint matched",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Green => "GREEN",
            Self::Incomplete | Self::Review => "YELLOW",
            Self::Red => "RED",
        }
    }
}

pub fn explain(i: Issue) -> &'static str {
    match i {
        Issue::Missing => "Source absent or disabled",
        Issue::Denied => "Access unavailable at standard privileges",
        Issue::Unsupported => "Unsupported Windows data or file type",
        Issue::Unavailable => "Source unavailable",
        Issue::Malformed => "Unexpected source format",
        Issue::Truncated => "Record budget reached",
        Issue::TimedOut => "Time budget reached",
        Issue::Cancelled => "Cancelled",
        Issue::UnsafePath => "Unsupported or redirected file location",
        Issue::TooLarge => "Size limit reached",
        Issue::Changed => "Source changed during the check",
        Issue::Failed => "Could not complete this check",
    }
}

impl Observation {
    pub fn absent(check: Check, issue: Issue) -> Self {
        Self {
            check,
            value: Value::Unavailable,
            issue: Some(issue),
            examined: 0,
        }
    }
    pub fn direct(check: Check, value: Value) -> Self {
        Self {
            check,
            value,
            issue: None,
            examined: 0,
        }
    }
    pub fn binary(f: FileEvidence) -> Self {
        Self::direct(
            Check::File,
            Value::Binary {
                signature: f.signature,
                indicator: indicators::identify(&f.sha256),
            },
        )
    }
    pub fn journal(batch: &Batch, window: Window) -> Self {
        Self::journal_for(batch, window, None, false)
    }
    pub fn journal_for(
        batch: &Batch,
        window: Window,
        selected: Option<[u8; 32]>,
        second: bool,
    ) -> Self {
        let activity = if second { Check::Starts } else { Check::Sysmon };
        if batch.issue == Some(Issue::Cancelled) {
            return Self::absent(
                if batch.source == Source::Sysmon {
                    activity
                } else {
                    Check::Integrity
                },
                Issue::Cancelled,
            );
        }
        if batch.policy_comparable > batch.examined
            || batch.policy_comparable > 0
                && (batch.source != Source::CodeIntegrity || selected.is_none())
            || batch.driver_comparable > batch.examined
            || batch.driver_comparable > 0 && (second || selected.is_none())
            || batch.image_comparable > batch.examined
            || batch.image_comparable > 0 && selected.is_none()
            || selected == Some([0; 32])
            || second
                && batch
                    .events
                    .iter()
                    .any(|e| e.id != 1 || e.subject != Subject::Restricted)
            || batch.examined > MAX_RECORDS
            || batch.events.len() > batch.examined
            || batch.comparable > batch.starts_seen
            || batch.starts_seen > batch.examined
        {
            return Self::absent(
                if batch.source == Source::Sysmon {
                    activity
                } else {
                    Check::Integrity
                },
                Issue::Malformed,
            );
        }
        let mut records = std::collections::BTreeMap::new();
        let mut invalid = std::collections::BTreeSet::new();
        for event in &batch.events {
            if event.record == 0
                || !window.contains(event.at)
                || records
                    .insert(event.record, event)
                    .is_some_and(|prior| prior != event)
            {
                invalid.insert(event.record);
            }
        }
        // A ProcessGuid should describe a single start. Record-number
        // duplicates are already collapsed above. Distinct starts that claim
        // the same GUID cannot support a file or game link.
        let mut repeated = std::collections::BTreeSet::new();
        if batch.source == Source::Sysmon {
            let mut first = std::collections::BTreeMap::new();
            for e in records.values().filter(|e| e.id == 1) {
                if let Some(guid) = e.process.filter(|&g| g != 0)
                    && let Some(prior) = first.insert(guid, e.record)
                {
                    invalid.extend([prior, e.record]);
                    repeated.insert(guid);
                }
            }
            for e in records.values() {
                if e.actor.is_some_and(|actor| repeated.contains(&actor)) {
                    invalid.insert(e.record);
                }
            }
        }
        // Keep security fingerprints separate from game-activity evidence.
        // Borrow rows in the validated record index instead of cloning
        // the whole batch and constructing another index over it.
        let projected: Vec<_> = records
            .values()
            .copied()
            .filter(|e| !invalid.contains(&e.record) && e.subject != Subject::Restricted)
            .collect();
        let a = evidence::review_indexed(batch.source, &projected, window);
        let (check, value) = match batch.source {
            Source::CodeIntegrity => (
                Check::Integrity,
                Value::Decisions {
                    links: {
                        let mut links = PolicyLinks {
                            compared: selected.is_some(),
                            comparable: batch.policy_comparable.min(a.audits + a.blocks) as u32,
                            ..Default::default()
                        };
                        if let Some(hash) = selected {
                            for event in records.values().filter(|e| {
                                e.subject == Subject::Game
                                    && matches!(e.id, 3076 | 3077)
                                    && e.version == 5
                                    && !invalid.contains(&e.record)
                                    && e.sha256 == Some(hash)
                            }) {
                                links.file_audits += u32::from(event.id == 3076);
                                links.file_blocks += u32::from(event.id == 3077);
                                links.first =
                                    Some(links.first.map_or(event.at, |t| t.min(event.at)));
                            }
                        }
                        links
                    },
                    audits: a.audits as u32,
                    blocks: a.blocks as u32,
                    details: a.signatures as u32,
                },
            ),
            Source::Sysmon => {
                let indicator = batch
                    .events
                    .iter()
                    .filter(|e| {
                        e.subject == Subject::Restricted
                            && e.id == 1
                            && !invalid.contains(&e.record)
                            && e.process.is_some_and(|id| id != 0)
                            && window.contains(e.at)
                    })
                    .filter_map(|e| Some((indicators::identify(&e.sha256?)?, e.at)))
                    .min_by_key(|&(id, at)| (at, id));
                let candidates = records
                    .values()
                    .filter(|e| {
                        !invalid.contains(&e.record)
                            && e.subject == Subject::Game
                            && matches!(e.id, 7 | 8 | 10 | 25)
                    })
                    .count();
                let unlinked = candidates.saturating_sub(
                    a.image_loads + a.remote_threads + a.process_opens + a.image_alerts,
                );
                let module_count = records
                    .values()
                    .filter(|e| {
                        e.id == 7 && e.subject == Subject::Game && !invalid.contains(&e.record)
                    })
                    .count();
                let links = crate::links::correlate(
                    records
                        .values()
                        .copied()
                        .filter(|e| !invalid.contains(&e.record)),
                    selected,
                    batch.image_comparable.min(module_count),
                    batch.driver_comparable.min(a.driver_loads),
                );
                (
                    activity,
                    Value::Activity(Activity {
                        links,
                        starts_seen: batch.starts_seen as u32,
                        comparable: batch.comparable as u32,
                        starts: a.starts as u32,
                        exits: a.exits as u32,
                        drivers: a.driver_loads as u32,
                        images: a.image_loads as u32,
                        threads: a.remote_threads as u32,
                        alerts: a.image_alerts as u32,
                        opens: a.process_opens as u32,
                        disruptions: (a.service_changes + a.config_changes + a.errors) as u32,
                        lead_time: a.lead_at,
                        unlinked: unlinked as u32,
                        indicator,
                    }),
                )
            }
        };
        let issue = batch.issue.or_else(|| {
            (!invalid.is_empty()
                || matches!(
                    a.gap_reason,
                    Some(
                        evidence::Gap::RecordConflict
                            | evidence::Gap::Malformed
                            | evidence::Gap::LimitExceeded
                    )
                ))
            .then_some(Issue::Malformed)
        });
        if batch.examined == 0
            && let Some(i) = issue
        {
            return Self::absent(check, i);
        }
        Self {
            check,
            value,
            issue,
            examined: batch.examined as u32,
        }
    }

    pub fn reference(&self) -> Option<u16> {
        match self.value {
            Value::Binary { indicator, .. } => indicator,
            Value::Activity(a) => a.indicator.map(|p| p.0),
            _ => None,
        }
    }
    pub fn missing(&self) -> bool {
        self.issue.is_some()
            || matches!(
                self.value,
                Value::Unavailable
                    | Value::Binary {
                        signature: Signature::UnknownOffline,
                        ..
                    }
            )
    }
    pub fn outcome(&self) -> Outcome {
        if self.reference().is_some() {
            // An exact file safety warning is distinct from a gameplay finding.
            return if self.issue.is_none() {
                Outcome::Red
            } else {
                Outcome::Review
            };
        }
        let review = match self.value {
            Value::Firmware(Firmware::Bios)
            | Value::Tpm(Tpm::V1 | Tpm::Absent)
            | Value::Secure(false) => true,
            Value::Binary {
                signature: Signature::Invalid | Signature::Untrusted | Signature::Unsigned,
                ..
            } => true,
            Value::Activity(a) => a.threads + a.alerts > 0,
            Value::Decisions { blocks, .. } => blocks > 0,
            Value::Defender {
                alerts, drivers, ..
            } => alerts > 0 || drivers.blocks > 0,
            _ => false,
        };
        if review {
            Outcome::Review
        } else if self.missing() {
            Outcome::Incomplete
        } else {
            Outcome::Green
        }
    }

    pub fn short(&self) -> String {
        match self.value {
            Value::Unavailable => explain(self.issue.unwrap_or(Issue::Unavailable)).into(),
            Value::Firmware(f) => match f {
                Firmware::Uefi => "UEFI reported",
                Firmware::Bios => "Legacy BIOS reported",
            }
            .into(),
            Value::Tpm(t) => match t {
                Tpm::V2 => "2.0 reported",
                Tpm::V1 => "1.2 reported",
                Tpm::Absent => "No TPM reported",
            }
            .into(),
            Value::Secure(enabled) => if enabled {
                "On in Windows"
            } else {
                "Off in Windows"
            }
            .into(),
            Value::Activity(a) => {
                if let Some((id, t)) = a.indicator {
                    return format!("AC-{id:03} logged at {} UTC", calendar::clock(t));
                }
                if self.check == Check::Starts {
                    return format!("SHA-256 on {} of {} starts", a.comparable, a.starts_seen);
                }
                if a.links.file_threads > 0 {
                    return format!("Game threads linked to file   {}", a.links.file_threads);
                }
                if a.alerts > 0 || a.threads > 0 {
                    return format!(
                        "Image alerts {}  /  Cross-process threads {}",
                        a.alerts, a.threads
                    );
                }
                if a.links.file_drivers > 0 {
                    return format!("Driver loads matching file   {}", a.links.file_drivers);
                }
                if a.links.file_modules + a.links.file_opens > 0 {
                    return format!(
                        "Selected file / {} loads, {} opens",
                        a.links.file_modules, a.links.file_opens
                    );
                }
                let starts = if a.starts == 0 {
                    "No game start".to_owned()
                } else {
                    format!("Game starts {}", a.starts)
                };
                format!(
                    "{starts}  /  SHA-256 on {} of {} starts",
                    a.comparable, a.starts_seen
                )
            }
            Value::Decisions {
                audits,
                blocks,
                links,
                ..
            } => {
                let n = links.file_audits + links.file_blocks;
                if n > 0 {
                    format!("Blocks {blocks}  /  Audits {audits}  /  File matches {n}")
                } else {
                    format!("Blocks {blocks}  /  Audits {audits}")
                }
            }
            Value::Defender {
                alerts, drivers, ..
            } => format!(
                "Game-related alerts {alerts}  /  Driver blocks {}",
                drivers.blocks
            ),
            Value::Binary {
                signature,
                indicator,
            } => {
                if let Some(id) = indicator {
                    format!("AC-{id:03} exact file fingerprint")
                } else {
                    match signature {
                        Signature::Embedded => "Embedded signature verified offline",
                        Signature::Catalog => "Catalog signature verified offline",
                        Signature::Unsigned => "No recognized signature",
                        Signature::Invalid => "Signature verification failed",
                        Signature::Untrusted => "Untrusted signature chain",
                        Signature::UnknownOffline => "Offline verification inconclusive",
                    }
                    .into()
                }
            }
        }
    }
    pub fn context(&self) -> String {
        let extra=match self.value {
            Value::Firmware(_)=>"Boot mode only. Secure Boot has a separate check.".into(),
            Value::Tpm(_)=>"Local TPM version only. Readiness and remote attestation are unknown.".into(),
            Value::Secure(_)=>"Local Windows state. Check the publisher's requirements separately.".into(),
            Value::Activity(a) if self.check==Check::Starts=>{
                let file=if a.links.compared {format!(" Selected file matched {} starts.",a.links.file_starts)}else{String::new()};
                let when=a.links.first.map_or(String::new(),|t|format!(" First match at {} UTC.",calendar::clock(t)));
                format!("Local start records only. Compared {} of {} starts by SHA-256.{file}{when} No game interaction or connection to another computer verified.",a.comparable,a.starts_seen)
            }
            Value::Activity(a)=>{
                let when=a.lead_time.map_or(String::new(),|t|format!(" Lead logged at {} UTC.",calendar::clock(t)));
                format!("SHA-256 compared for {} of {} system process-start records.\r\n  Game name filter. Starts {}, exits {}, opens {}, images {}, threads {}, image alerts {}.\r\n  System driver loads {}, logging changes/errors {}, unlinked events {}.{when}\r\n  Source and target pairs with an open followed by a thread   {}.\r\n  An open handle does not prove memory use. Security tools can create threads.{}",a.comparable,a.starts_seen,a.starts,a.exits,a.opens,a.images,a.threads,a.alerts,a.drivers,a.disruptions,a.unlinked,a.links.chains,a.links.file_summary())
            }
            Value::Decisions{details,links,..}=>{
                let matched=if links.compared { format!(" Compared {} whole-file hashes. Selected file matches in {} audits and {} blocks.",links.comparable,links.file_audits,links.file_blocks) }else{String::new()};
                let when=links.first.map_or(String::new(),|t|format!(" First match at {} UTC.",calendar::clock(t)));
                format!("Game requester name only. Linked signature records {details}.{matched}{when}\r\n  A policy block is a prevented action. An audit is informational. Neither establishes use.")
            },
            Value::Defender{first,labels,responses,drivers,..}=>{
                let when=first.map_or(String::new(),|t|format!("First alert logged at {} UTC. ",calendar::clock(t)));
                let names=if labels==0{String::new()}else{format!("Recorded labels include {}. ",crate::catalog::describe(labels))};
                let asr=drivers.first.map_or(String::new(),|t|format!(" First driver rule record at {} UTC.",calendar::clock(t)));
                format!("{when}{names}Linked responses {responses}. A response can mean Allow.\r\n  Vulnerable driver write rule, blocks {}, audits {}.{asr}\r\n  A blocked write or audit cannot establish a load. No attribution to a game or player.", drivers.blocks,drivers.audits)
            }
            Value::Binary{indicator:Some(_),..}=>"Exact SHA-256 match to a documented dropper. File presence does not establish execution.".into(),
            Value::Binary{..}=>"No match in the historical file safety list. No trusted game-build baseline. Offline checks may lack revocation data.".into(),
            Value::Unavailable=>"Missing information carries no suspicion. Do not change protection settings.".into(),
        };
        if let Some(i) = self.issue
            && self.value != Value::Unavailable
        {
            format!("Partial check. {}. {extra}", explain(i))
        } else {
            extra
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub code: String,
    pub scope: Scope,
    pub start: i64,
    pub finish: i64,
    pub items: Vec<Observation>,
    pub clock_shift: bool,
}
impl Report {
    pub fn shared_references(&self, second: &Report) -> String {
        let labels = |r: &Report| {
            r.items
                .iter()
                .filter(|o| !o.missing())
                .find_map(|o| match o.value {
                    Value::Defender { labels, .. } => Some(labels),
                    _ => None,
                })
        };
        let common = self
            .items
            .iter()
            .filter(|o| !o.missing())
            .filter_map(Observation::reference)
            .find(|&id| {
                second
                    .items
                    .iter()
                    .any(|o| !o.missing() && o.reference() == Some(id))
            });
        if let Some(id) = common {
            return format!(
                "Both reports show AC-{id:03}. Seek security help. This does not show transfer or use."
            );
        }
        if let (Some(a), Some(b)) = (labels(self), labels(second)) {
            return format!(
                "Defender categories in both reports   {}. Shared labels cannot identify a common file.",
                (a & b).count_ones()
            );
        }
        "Shared Defender categories unavailable. Missing records carry no suspicion.".into()
    }
    pub fn timing(&self) -> Option<&'static str> {
        if self.scope.mode != Mode::Match || !self.scope.sysmon || !self.scope.defender {
            return None;
        }
        let first = self.items.iter().find_map(|o| match o.value {
            Value::Defender { first, .. } if o.issue.is_none() => first,
            _ => None,
        })?;
        let span = self.items.iter().find_map(|o| match o.value {
            Value::Activity(a) if o.issue.is_none() && a.disruptions == 0 && !self.clock_shift => {
                a.links.game
            }
            _ => None,
        });
        Some(match span {
            Some(g) if first > g.start && first < g.end => {
                "The first named alert was logged between one game start and its matching exit. Timing alone cannot link the alert to play."
            }
            Some(g) if first == g.start || first == g.end => {
                "The first named alert and a game boundary share a logged second. Their order is uncertain."
            }
            Some(_) => {
                "The first named alert falls outside the single observed game session. Other activity may be unlogged."
            }
            None => "No reliable single game start and exit pair for timing the first named alert.",
        })
    }
    pub fn complete(&self) -> usize {
        self.items.iter().filter(|i| !i.missing()).count()
    }
    pub fn outcome(&self) -> Outcome {
        if self.items.is_empty()
            || !calendar::current(self.start)
            || !calendar::current(self.finish)
            || !self.items.iter().map(|r| r.check).eq(self.scope.checks())
            || !self.scope.validate(self.start)
        {
            return Outcome::Incomplete;
        }
        let has = |x| self.items.iter().any(|i| i.outcome() == x);
        if has(Outcome::Red) && !self.clock_shift {
            Outcome::Red
        } else if has(Outcome::Review) || has(Outcome::Red) {
            Outcome::Review
        } else if has(Outcome::Incomplete) || self.clock_shift || self.scope.mode.timed() {
            // Local logs can support a positive observation. A client cannot
            // attest continuous capture or its own historical clock.
            Outcome::Incomplete
        } else {
            Outcome::Green
        }
    }
    pub fn next(&self) -> &'static str {
        if self.clock_shift {
            return "Clock changed during collection. Verify the time before relying on this result.";
        }
        match self.outcome() {
            Outcome::Red => {
                "Matches a published malware fingerprint. Stop and seek security support. No proof of cheating."
            }
            Outcome::Review
                if self
                    .items
                    .iter()
                    .any(|i| i.check.is_log() && i.outcome() == Outcome::Review) =>
            {
                "Check the event details and original gameplay. Security tools or unrelated activity may explain the record."
            }
            Outcome::Review
                if self
                    .items
                    .iter()
                    .any(|i| i.check == Check::File && i.outcome() == Outcome::Review) =>
            {
                "Confirm the file source. An unsigned or untrusted file alone does not establish use."
            }
            Outcome::Review => {
                "Check the event's setup requirements. A Windows configuration issue carries no cheating verdict."
            }
            Outcome::Incomplete if self.scope.mode.timed() => {
                "Local records cannot verify continuous coverage. Review original gameplay. Missing records carry no suspicion."
            }
            Outcome::Incomplete => {
                "A required check could not be verified. Use the manual review process. No suspicion is implied."
            }
            Outcome::Green if self.scope.mode == Mode::File => {
                "One signed file checked against a limited historical list. No game-build comparison."
            }
            Outcome::Green => {
                "Local setup checks completed. This result says nothing about past gameplay."
            }
        }
    }
}
