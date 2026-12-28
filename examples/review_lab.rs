//! A false-positive case with no files, Windows adapters, or live data.
//! Run with cargo run --locked --example review_lab
use matchcheck::{
    checks::{Observation, Outcome, Value},
    model::{Batch, Event, Source, Subject, Window},
    projection::ProjectedIds,
    receipt,
};

const PERIOD: Window = Window {
    start: 100,
    end: 200,
};
const CHOSEN: [u8; 32] = [0xa5; 32];
const GAME: u128 = 10;
const ACTOR: u128 = 20;

fn start(record: u64, subject: Subject, process: u128) -> Event {
    Event {
        id: 1,
        version: 5,
        at: 100 + record as i64,
        record,
        subject,
        process: Some(process),
        actor: None,
        activity: None,
        sha256: (subject == Subject::Restricted).then_some(CHOSEN),
    }
}

// The last row is unrelated and would normally be discarded. The question
// is whether it makes the earlier evidence ambiguous. Record order can vary.
fn trace(disputed_id: u128) -> [Event; 4] {
    [
        start(1, Subject::Game, GAME),
        start(2, Subject::Restricted, ACTOR),
        Event {
            id: 8,
            version: 2,
            at: 110,
            actor: Some(ACTOR),
            ..start(3, Subject::Game, GAME)
        },
        start(4, Subject::Unknown, disputed_id),
    ]
}

fn replay<'a>(rows: impl IntoIterator<Item = &'a Event>) -> Observation {
    let mut batch = Batch::empty(Source::Sysmon);
    let mut keys = ProjectedIds::default();
    for row in rows {
        batch.examined += 1;
        keys.record(row.record);
        if row.id == 1 {
            batch.starts_seen += 1;
            batch.comparable += usize::from(row.sha256.is_some());
            keys.start(row.process, row.record);
        }
        if row.subject != Subject::Unknown {
            batch.events.push(row.clone());
        }
    }
    keys.finish(&mut batch);
    Observation::journal_for(&batch, PERIOD, Some(CHOSEN), false)
}

fn links(summary: &Observation) -> (u32, u32) {
    let Value::Activity(a) = summary.value else {
        panic!("Expected activity")
    };
    (a.links.file_starts, a.links.file_threads)
}

fn main() {
    println!("MatchCheck   |   Synthetic case   |   No PC scan\n");
    println!("One selected file, one game, one thread event.");
    println!("Only the last start's process identifier changes.\n");
    for (scenario, other, expected) in [
        ("Distinct identities", 30, Outcome::Review),
        ("Conflicting identity", ACTOR, Outcome::Incomplete),
    ] {
        let rows = trace(other);
        let result = replay(&rows);
        assert_eq!(replay(rows.iter().rev()), result);
        assert_eq!(result.outcome(), expected);
        let (starts, threads) = links(&result);
        println!(
            "{scenario:<21}  file starts {starts}   linked threads {threads}   {}",
            result.outcome().headline()
        );
        assert_eq!(
            receipt::decode(&receipt::encode(&result), Some(PERIOD)),
            Some(result)
        );
    }
    println!("\nThe conflict removes the attribution. Neither case proves misconduct.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use matchcheck::model::Issue;

    #[test]
    fn offline_lab_shows_the_engine_results() {
        // Keep the script-free illustration honest. The browser test also
        // checks that each radio control exposes only its own result.
        let page = include_str!("../docs/Evidence-Lab.html");
        for (case, id) in [("separate", 30), ("disputed", ACTOR)] {
            let observation = replay(&trace(id));
            let (starts, threads) = links(&observation);
            let marker = format!(r#"<div id="{case}-result""#);
            assert_eq!(page.matches(&marker).count(), 1);
            let result = page
                .split_once(&marker)
                .unwrap()
                .1
                .split_once("<p>")
                .unwrap()
                .0;
            let expected = format!(
                "<dl><div><dt>File starts</dt><dd>{starts}</dd></div><div><dt>Linked threads</dt><dd>{threads}</dd></div></dl><h3>{}</h3>",
                observation.outcome().headline()
            );
            assert!(
                result
                    .lines()
                    .map(str::trim)
                    .collect::<String>()
                    .ends_with(&expected)
            );
        }
    }

    #[test]
    fn every_arrival_order_preserves_the_result() {
        for (id, counts, issue) in [(30, (1, 1), None), (ACTOR, (0, 0), Some(Issue::Malformed))] {
            let rows = trace(id);
            let expected = replay(&rows);
            assert_eq!(links(&expected), counts);
            assert_eq!(expected.issue, issue);
            let mut permutations = 0;
            for a in 0..4 {
                for b in 0..4 {
                    for c in 0..4 {
                        if a == b || b == c || a == c {
                            continue;
                        }
                        let d = 6 - a - b - c;
                        assert_eq!(replay([&rows[a], &rows[b], &rows[c], &rows[d]]), expected);
                        permutations += 1;
                    }
                }
            }
            assert_eq!(permutations, 24);
        }
    }

    #[test]
    fn cancelling_a_batch_discards_already_collected_matches() {
        let rows = trace(30);
        let mut batch = Batch::empty(Source::Sysmon);
        batch.events = rows[..3].to_vec();
        batch.examined = 3;
        batch.starts_seen = 2;
        batch.comparable = 1;
        batch.issue = Some(Issue::Cancelled);
        let item = Observation::journal_for(&batch, PERIOD, Some(CHOSEN), false);
        assert_eq!(item.value, Value::Unavailable);
        assert_eq!(item.issue, Some(Issue::Cancelled));
        assert_eq!(item.examined, 0);
        assert!(receipt::decode(&receipt::encode(&item), Some(PERIOD)).is_none());
    }
}
