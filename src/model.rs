//! Boundary types between narrowly scoped Windows readers and pure review logic.
//! No path, process name, account name or unbounded text crosses this boundary.
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const MAX_RECORDS: usize = 10_000;
pub const MAX_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SECONDS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    Missing,
    Denied,
    Unsupported,
    Unavailable,
    Malformed,
    Truncated,
    TimedOut,
    Cancelled,
    UnsafePath,
    TooLarge,
    Changed,
    Failed,
}

pub struct Budget {
    cancelled: AtomicBool,
    start: Instant,
    limit: Duration,
}

impl Budget {
    pub fn new(limit: Duration) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            start: Instant::now(),
            limit: limit.min(Duration::from_secs(MAX_SECONDS)),
        }
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
    pub fn check(&self) -> Result<(), Issue> {
        if self.cancelled.load(Ordering::Acquire) {
            Err(Issue::Cancelled)
        } else if self.start.elapsed() >= self.limit {
            Err(Issue::TimedOut)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Source {
    Sysmon,
    CodeIntegrity,
}

/// Half-open UTC interval in Unix seconds [start, end).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Subject {
    /// Exact image basename candidate only. No publisher identity assertion.
    Game,
    /// An executable outside the title, retained only if a reference matched.
    Restricted,
    /// No reliable subject, or global service/driver metadata.
    Unknown,
}

/// All IDs and hashes here are transient, for in-memory joins only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: u16,
    pub version: u8,
    pub at: i64,
    pub record: u64,
    pub subject: Subject,
    /// For event 8/10 this is the target game process. Otherwise the game process.
    pub process: Option<u128>,
    /// For event 8/10 this is the initiating process.
    pub actor: Option<u128>,
    pub activity: Option<u128>,
    /// Only a typed, matching SHA256 on a process start or selected module, driver or policy record.
    pub sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct Batch {
    pub source: Source,
    /// Number of candidate events examined, including those discarded.
    pub examined: usize,
    /// Sysmon 1 records examined, before discarding non-title names.
    pub starts_seen: usize,
    /// Subset of the above with exactly one usable SHA-256. Counts only.
    pub comparable: usize,
    /// Title image records with a usable hash compared to the chosen file.
    pub image_comparable: usize,
    pub driver_comparable: usize,
    pub policy_comparable: usize,
    pub events: Vec<Event>,
    pub issue: Option<Issue>,
    /// Positive, independent assurance for a synthetic or controlled log source.
    /// Real local queries cannot establish uninterrupted logging or filter coverage.
    pub coverage_known: bool,
}

impl Batch {
    pub fn empty(source: Source) -> Self {
        Self {
            source,
            examined: 0,
            starts_seen: 0,
            comparable: 0,
            image_comparable: 0,
            driver_comparable: 0,
            policy_comparable: 0,
            events: Vec::new(),
            issue: None,
            coverage_known: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    Embedded,
    Catalog,
    Unsigned,
    Invalid,
    Untrusted,
    UnknownOffline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEvidence {
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firmware {
    Uefi,
    Bios,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tpm {
    V2,
    V1,
    Absent,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriverSignals {
    /// Counts of ASR records for a single rule. Never combined with Sysmon 6.
    pub blocks: u32,
    pub audits: u32,
    pub first: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyLinks {
    pub compared: bool,
    pub comparable: u32,
    pub file_audits: u32,
    pub file_blocks: u32,
    pub first: Option<i64>,
}
