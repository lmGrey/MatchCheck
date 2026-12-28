//! Keep contradictory identities from disappearing during privacy filtering.
//! The reader must use a fresh index for each bounded channel query. Only
//! numeric join keys survive between rows. It is consumed before reporting.
use crate::model::{Batch, Issue};
use std::collections::{BTreeMap, BTreeSet};

// A nonmatching row can invalidate one we retain. Check the numeric keys
// before dropping unrelated records. These bounded maps never leave the
// query worker and do not retain the paths or digests of unrelated files.
#[derive(Default)]
pub struct ProjectedIds {
    records: BTreeSet<u64>,
    starts: BTreeMap<u128, u64>,
    ambiguous_records: BTreeSet<u64>,
    ambiguous_starts: BTreeSet<u128>,
}
impl ProjectedIds {
    /// Note each header before checking the filename or hash.
    pub fn record(&mut self, record: u64) {
        if !self.records.insert(record) {
            // Retransmission and an actual conflicting record cannot be
            // distinguished after minimization. Withhold both conservatively.
            self.ambiguous_records.insert(record);
        }
    }

    /// Note every supported start, even when its payload will be dropped.
    pub fn start(&mut self, process: Option<u128>, record: u64) {
        if let Some(guid) = process.filter(|&id| id != 0)
            && self.starts.insert(guid, record).is_some()
        {
            self.ambiguous_starts.insert(guid);
        }
    }

    /// Remove both sides of conflicts, including dependent interactions.
    pub fn finish(mut self, batch: &mut Batch) {
        if self.ambiguous_records.is_empty() && self.ambiguous_starts.is_empty() {
            return;
        }
        batch.issue.get_or_insert(Issue::Malformed);
        for (guid, record) in self.starts {
            if self.ambiguous_records.contains(&record) {
                self.ambiguous_starts.insert(guid);
            }
        }
        let conflicts = |id| self.ambiguous_starts.contains(&id);
        batch.events.retain(|e| {
            !self.ambiguous_records.contains(&e.record)
                && !e.process.is_some_and(conflicts)
                && !e.actor.is_some_and(conflicts)
        });
    }
}
