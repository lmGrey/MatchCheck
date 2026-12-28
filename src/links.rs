//! Additional joins on the same bounded Sysmon projection. Never emit raw
//! identifiers. Refuse ambiguous lifetimes or ties at one-second granularity.
use crate::model::{Event, Subject, Window};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Links {
    /// True only when a stable digest came from the optional file worker.
    pub compared: bool,
    pub image_comparable: u32,
    pub driver_comparable: u32,
    pub file_drivers: u32,
    pub file_starts: u32,
    pub file_modules: u32,
    pub file_opens: u32,
    pub file_threads: u32,
    /// First recorded start, driver or linked image load for the selected bytes.
    pub first: Option<i64>,
    /// Distinct source/target GUID pairs with an open before a thread.
    pub chains: u32,
    /// Only report a bracket when exactly one game start and exit agree.
    pub game: Option<Window>,
}
impl Links {
    pub fn has_file_facts(self) -> bool {
        self.file_starts
            + self.file_modules
            + self.file_opens
            + self.file_threads
            + self.image_comparable
            + self.driver_comparable
            + self.file_drivers
            > 0
            || self.first.is_some()
    }
    pub fn file_summary(self) -> String {
        if !self.compared {
            return String::new();
        }
        let when = self.first.map_or_else(String::new, |t| {
            format!(" First file match at {} UTC.", crate::calendar::clock(t))
        });
        format!(
            "\r\n  Selected file matches by SHA-256. Starts {}, game module loads {} (hashes checked {}), system driver loads {} (hashes checked {}).\r\n  Game opens linked to the file {}, threads {}.{when}\r\n  A driver load is system-wide. These records cannot establish intent.",
            self.file_starts,
            self.file_modules,
            self.image_comparable,
            self.file_drivers,
            self.driver_comparable,
            self.file_opens,
            self.file_threads
        )
    }
}

#[derive(Default)]
struct Life {
    start: Option<(i64, Subject, bool)>,
    end: Option<i64>,
    ambiguous: bool,
}
impl Life {
    fn holds(&self, at: i64, role: Subject) -> bool {
        !self.ambiguous
            && self.start.is_some_and(|(t, s, _)| t < at && s == role)
            && self.end.is_none_or(|t| at < t)
    }
}

pub(crate) fn correlate<'a>(
    unique: impl Iterator<Item = &'a Event> + Clone,
    digest: Option<[u8; 32]>,
    image_comparable: usize,
    driver_comparable: usize,
) -> Links {
    let mut result = Links {
        compared: digest.is_some(),
        image_comparable: image_comparable as u32,
        driver_comparable: driver_comparable as u32,
        ..Default::default()
    };
    let matches = |e: &Event| digest.is_some() && digest == e.sha256;
    let mut lifetimes = BTreeMap::<u128, Life>::new();
    let mut starts = 0;
    let mut exits = 0;
    for e in unique.clone() {
        if e.subject == Subject::Game {
            starts += u32::from(e.id == 1);
            exits += u32::from(e.id == 5);
        }
        let Some(id) = e.process.filter(|id| *id != 0) else {
            continue;
        };
        match (e.id, e.subject) {
            (1, Subject::Game | Subject::Restricted) => {
                let life = lifetimes.entry(id).or_default();
                life.ambiguous |= life.start.replace((e.at, e.subject, matches(e))).is_some();
            }
            (5, Subject::Game) => {
                let life = lifetimes.entry(id).or_default();
                life.ambiguous |= life.end.replace(e.at).is_some();
            }
            _ => {}
        }
    }
    for life in lifetimes.values() {
        let Some((start, role, chosen)) = life.start else {
            continue;
        };
        if life.ambiguous || life.end.is_some_and(|end| end <= start) {
            continue;
        }
        if starts == 1
            && exits == 1
            && role == Subject::Game
            && let Some(end) = life.end
        {
            result.game = Some(Window { start, end });
        }
        if chosen && role == Subject::Restricted && life.end.is_none() {
            result.file_starts += 1;
            result.first = Some(result.first.map_or(start, |t| t.min(start)));
        }
    }
    let mut opened = BTreeMap::new();
    let mut threaded = BTreeSet::new();
    for e in unique {
        if e.id == 6 && e.subject == Subject::Unknown && matches(e) {
            result.file_drivers += 1;
            result.first = Some(result.first.map_or(e.at, |t| t.min(e.at)));
        }
        if !matches!(e.id, 7 | 8 | 10) || e.subject != Subject::Game {
            continue;
        }
        let Some(target) = e.process else { continue };
        if !lifetimes
            .get(&target)
            .is_some_and(|l| l.holds(e.at, Subject::Game))
        {
            continue;
        }
        if e.id == 7 {
            if matches(e) {
                result.file_modules += 1;
                result.first = Some(result.first.map_or(e.at, |t| t.min(e.at)));
            }
            continue;
        }
        let Some(actor) = e.actor.filter(|id| *id != 0 && *id != target) else {
            continue;
        };
        let mut linked = false;
        if let Some(life) = lifetimes.get(&actor) {
            if !life.holds(e.at, Subject::Restricted) || life.end.is_some() {
                continue;
            }
            linked = life.start.is_some_and(|(_, _, chosen)| chosen);
        }
        if e.id == 10 {
            result.file_opens += u32::from(linked);
            opened
                .entry((actor, target))
                .and_modify(|at: &mut i64| *at = (*at).min(e.at))
                .or_insert(e.at);
        } else {
            result.file_threads += u32::from(linked);
            threaded.insert((actor, target, e.at));
        }
    }
    result.chains = threaded
        .into_iter()
        .filter(|&(a, g, t)| opened.get(&(a, g)).is_some_and(|&first| first < t))
        .map(|(a, g, _)| (a, g))
        .collect::<BTreeSet<_>>()
        .len() as u32;
    result
}
