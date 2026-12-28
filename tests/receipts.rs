//! In-memory contract tests for the Windows text receipt. No file, event-log,
//! token, process or network adapters run. All times and observations are fake.
//! Numbered cases cover the receipt contract. Native flows have a separate harness.
#![cfg(windows)]

use matchcheck::{
    calendar::{MAX_AGE, MAX_WINDOW, PROFILE_END, PROFILE_START},
    checks::*,
    model::*,
    receipt::{self, Reject, decode, encode, read, render, valid_report},
};

const NOW: i64 = PROFILE_START + 14 * 86_400;
const WINDOW: Window = Window {
    start: NOW - 3600,
    end: NOW,
};
const CODE: &str = "TEST42";

#[test]
fn game_profile_is_pinned_in_facts_and_expected_by_the_reader() {
    for g in Game::ALL {
        assert_eq!(Game::lookup(g.profile()), Some(g));
        assert!(!g.filter().is_empty() && g.filter().iter().all(|n| PAUSE_ON.contains(n)));
        let mut r = match_review();
        r.scope.game = g;
        let body = round_trip(&r);
        assert!(body.contains(g.profile()) && body.contains(g.name()));
        for other in Game::ALL.into_iter().filter(|o| o != &g) {
            assert_eq!(
                read(body.as_bytes(), CODE, Mode::Match, other, r.finish),
                Err(Reject::WrongScope)
            );
        }
    }
    assert!(Game::lookup("UNREVIEWED").is_none());
}

#[test]
fn report_id_matches_checksum_and_demo_format_is_incompatible() {
    let r = setup();
    let doc = round_trip(&r);
    let (body, hash) = doc.rsplit_once("SHA256 ").unwrap();
    let id = receipt::report_id(&r).unwrap();
    assert_eq!(id.replace('-', ""), hash[..12].to_ascii_uppercase());
    let mut other = r.clone();
    other.code = "TEST99".into();
    assert_ne!(receipt::report_id(&other), Some(id));
    let changed = if cfg!(feature = "ui-harness") {
        body.replace("DEMO FICTITIOUS DATA ONLY", "INTERNAL TEST ONLY")
    } else {
        body.replace("INTERNAL TEST ONLY", "DEMO FICTITIOUS DATA ONLY")
    };
    let hash = receipt::digest(changed.as_bytes()).unwrap();
    let trial = format!("{changed}SHA256 {hash}\r\n");
    assert_eq!(
        read(trial.as_bytes(), CODE, Mode::Setup, Game::Warzone, r.finish),
        Err(Reject::Damaged)
    );
}

fn setup() -> Report {
    Report {
        code: CODE.into(),
        start: NOW,
        finish: NOW + 1,
        clock_shift: false,
        scope: Scope {
            game: Game::Warzone,
            mode: Mode::Setup,
            window: None,
            sysmon: false,
            integrity: false,
            defender: false,
            file: false,
        },
        items: vec![
            Observation::direct(Check::Firmware, Value::Firmware(Firmware::Uefi)),
            Observation::direct(Check::Tpm, Value::Tpm(Tpm::V2)),
            Observation::direct(Check::SecureBoot, Value::Secure(true)),
        ],
    }
}

fn match_review() -> Report {
    let mut r = setup();
    r.scope.mode = Mode::Match;
    r.scope.window = Some(WINDOW);
    r.scope.sysmon = true;
    r.items
        .push(Observation::journal(&Batch::empty(Source::Sysmon), WINDOW));
    r
}

fn file(signature: Signature, indicator: Option<u16>) -> Observation {
    Observation::direct(
        Check::File,
        Value::Binary {
            signature,
            indicator,
        },
    )
}

fn event(id: u16, record: u64, at: i64) -> Event {
    Event {
        id,
        record,
        at,
        version: 1,
        subject: Subject::Game,
        process: Some(7),
        actor: matches!(id, 8 | 10).then_some(33),
        activity: None,
        sha256: None,
    }
}

fn sysmon(events: Vec<Event>) -> Observation {
    let batch = Batch {
        source: Source::Sysmon,
        starts_seen: events.iter().filter(|e| e.id == 1).count(),
        image_comparable: 0,
        driver_comparable: 0,
        policy_comparable: 0,
        comparable: events
            .iter()
            .filter(|e| e.id == 1 && e.sha256.is_some())
            .count(),
        examined: events.len(),
        events,
        issue: None,
        coverage_known: false,
    };
    Observation::journal(&batch, WINDOW)
}

fn round_trip(report: &Report) -> String {
    let doc = render(report).expect("valid synthetic report");
    assert_eq!(render(report).as_deref(), Some(doc.as_str()));
    assert_eq!(
        read(
            doc.as_bytes(),
            CODE,
            report.scope.mode,
            report.scope.game,
            report.finish
        )
        .as_ref(),
        Ok(report)
    );
    assert!(doc.len() <= receipt::MAX_REPORT && doc.is_ascii());
    doc
}

#[test]
fn cases_01_02_pending_declined_cancelled_or_extra_rows_have_no_receipt() {
    let good = setup();
    for partial in 0..good.items.len() {
        let mut r = good.clone();
        r.items.truncate(partial);
        assert!(render(&r).is_none());
    }
    let mut r = match_review();
    r.items.push(r.items[0]);
    assert!(render(&r).is_none());
    r.items.pop();
    r.items.swap(0, 1);
    assert!(render(&r).is_none());
    r.items.swap(0, 1);
    r.items[3].issue = Some(Issue::Cancelled);
    assert!(render(&r).is_none());
    r.items[3] = Observation::absent(Check::Sysmon, Issue::Cancelled);
    assert!(render(&r).is_none());
    // There is no serializable observation for party status, screen sharing,
    // or the late result of a worker whose session is no longer active.
    assert!(decode("PartyWarning OK 0 1", None).is_none());
}

#[test]
fn cases_03_04_setup_and_passive_context_never_claim_match_coverage() {
    let r = setup();
    assert_eq!(r.outcome(), Outcome::Green);
    assert_eq!(r.complete(), 3);
    let text = round_trip(&r);
    assert!(text.contains("Setup only") && text.contains("No gameplay"));
    let mut review = match_review();
    let start = event(1, 1, WINDOW.start);
    let load = event(7, 2, WINDOW.start + 5);
    let open = event(10, 3, WINDOW.start + 10);
    let driver = Event {
        subject: Subject::Unknown,
        process: None,
        ..event(6, 4, WINDOW.start + 15)
    };
    let mut evidence = vec![start, load, open, driver];
    review.items[3] = sysmon(evidence.clone());
    assert_eq!(review.items[3].outcome(), Outcome::Green);
    assert_eq!(review.outcome(), Outcome::Incomplete);
    let first = round_trip(&review);
    evidence.reverse();
    review.items[3] = sysmon(evidence);
    assert_eq!(round_trip(&review), first);
}

#[test]
fn cases_05_06_missing_truncated_or_zero_matches_stay_incomplete() {
    let mut r = match_review();
    assert_eq!(r.outcome(), Outcome::Incomplete);
    let text = round_trip(&r);
    assert!(text.contains("Skipped") && text.contains("Integrity") && text.contains("Defender"));
    for issue in [
        Issue::Missing,
        Issue::Denied,
        Issue::TimedOut,
        Issue::Truncated,
        Issue::Unavailable,
        Issue::Changed,
    ] {
        r.items[3] = Observation::absent(Check::Sysmon, issue);
        assert_eq!(r.outcome(), Outcome::Incomplete);
        assert_eq!(r.complete(), 3);
        assert!(round_trip(&r).contains(explain(issue)));
    }
    r.items
        .iter_mut()
        .for_each(|o| *o = Observation::absent(o.check, Issue::Denied));
    assert_eq!(r.complete(), 0);
    assert_eq!(r.outcome(), Outcome::Incomplete);
    round_trip(&r);
    r.items.pop();
    r.scope.sysmon = false;
    assert!(!valid_report(&r));
}

#[test]
fn case_07_setup_issues_get_review_without_an_accusation() {
    for (index, item) in [
        (
            0,
            Observation::direct(Check::Firmware, Value::Firmware(Firmware::Bios)),
        ),
        (1, Observation::direct(Check::Tpm, Value::Tpm(Tpm::V1))),
        (1, Observation::direct(Check::Tpm, Value::Tpm(Tpm::Absent))),
        (
            2,
            Observation::direct(Check::SecureBoot, Value::Secure(false)),
        ),
    ] {
        let mut r = setup();
        r.items[index] = item;
        assert_eq!(r.outcome(), Outcome::Review);
        assert!(!round_trip(&r).contains("RED    "));
    }
}

#[test]
fn cases_08_09_file_identity_cannot_be_reused_as_gameplay_history() {
    for (sig, expected) in [
        (Signature::Unsigned, Outcome::Review),
        (Signature::Untrusted, Outcome::Review),
        (Signature::Invalid, Outcome::Review),
        (Signature::UnknownOffline, Outcome::Incomplete),
        (Signature::Embedded, Outcome::Green),
        (Signature::Catalog, Outcome::Green),
    ] {
        let mut r = setup();
        r.scope.mode = Mode::File;
        r.scope.file = true;
        r.items = vec![file(sig, None)];
        assert_eq!(r.outcome(), expected);
        assert!(round_trip(&r).contains("File only"));
        // A rule index here is an inert display fixture, not real file data.
        r.items[0] = file(sig, Some(1));
        assert_eq!(r.outcome(), Outcome::Red);
        let text = round_trip(&r);
        assert!(text.contains("AC-001") && text.contains("does not establish execution"));
        assert!(!text.contains("start record"));
    }
}

#[test]
fn cases_10_11_12_ambiguous_joins_duplicate_events_and_half_open_boundaries() {
    let mut review = match_review();
    let start = event(1, 1, WINDOW.start);
    let thread = event(8, 2, WINDOW.start + 1);
    // Two copies of one cross-process event still represent one thread.
    review.items[3] = sysmon(vec![start.clone(), thread.clone(), thread.clone()]);
    assert_eq!(review.outcome(), Outcome::Review);
    assert!(matches!(
        review.items[3].value,
        Value::Activity(Activity { threads: 1, .. })
    ));
    round_trip(&review);
    for changed in [
        Event {
            process: Some(8),
            ..thread.clone()
        },
        Event {
            process: None,
            ..thread.clone()
        },
        Event {
            actor: thread.process,
            ..thread.clone()
        },
        Event {
            at: WINDOW.end,
            ..thread.clone()
        },
        Event {
            at: WINDOW.start - 1,
            ..thread.clone()
        },
    ] {
        review.items[3] = sysmon(vec![start.clone(), changed]);
        assert_eq!(review.outcome(), Outcome::Incomplete);
        round_trip(&review);
    }
}

#[test]
fn case_13_reject_expiry_future_and_wrong_session_or_mode() {
    let mut r = setup();
    let text = round_trip(&r);
    let bytes = text.as_bytes();
    assert!(read(bytes, CODE, Mode::Setup, Game::Warzone, r.finish + MAX_AGE).is_ok());
    for now in [r.finish - 1, r.finish + MAX_AGE + 1, i64::MIN, i64::MAX] {
        assert_eq!(
            read(bytes, CODE, Mode::Setup, Game::Warzone, now),
            Err(Reject::Expired)
        );
    }
    for code in ["TEST43", "test42", "", "TEST42\n"] {
        assert_eq!(
            read(bytes, code, Mode::Setup, Game::Warzone, r.finish),
            Err(Reject::WrongCode)
        );
    }
    for mode in [Mode::File, Mode::Match] {
        assert_eq!(
            read(bytes, CODE, mode, Game::Warzone, r.finish),
            Err(Reject::WrongScope)
        );
    }
    r.start = PROFILE_END - 2;
    r.finish = PROFILE_END - 1;
    let text = round_trip(&r);
    assert_eq!(
        read(
            text.as_bytes(),
            CODE,
            Mode::Setup,
            Game::Warzone,
            PROFILE_END
        ),
        Err(Reject::Expired)
    );
    for start in [PROFILE_START - 1, PROFILE_END, i64::MIN, i64::MAX] {
        r.start = start;
        r.finish = start;
        assert!(render(&r).is_none());
    }
}

#[test]
fn cases_14_15_exact_safety_warning_and_unrelated_gaps_have_separate_precedence() {
    let mut r = match_review();
    r.items[3] = Observation {
        check: Check::Sysmon,
        examined: 1,
        issue: None,
        value: Value::Activity(Activity {
            indicator: Some((1, WINDOW.start)),
            starts_seen: 1,
            comparable: 1,
            ..Default::default()
        }),
    };
    assert_eq!(r.outcome(), Outcome::Red);
    r.items[0] = Observation::absent(Check::Firmware, Issue::Denied);
    assert_eq!(r.outcome(), Outcome::Red);
    let text = round_trip(&r);
    assert!(text.contains("AC-001") && text.contains(explain(Issue::Denied)));
    r.items[3].issue = Some(Issue::Truncated);
    assert_eq!(r.outcome(), Outcome::Review);
    round_trip(&r);
    r.items[3].issue = None;
    r.clock_shift = true;
    assert_eq!(r.outcome(), Outcome::Review);
    round_trip(&r);
    r.clock_shift = false;
    r.items[3] = Observation::absent(Check::Sysmon, Issue::Missing);
    assert_eq!(r.outcome(), Outcome::Incomplete);
    round_trip(&r);
}

#[test]
fn conflicting_record_ids_are_checked_before_filtering_restricted_events() {
    let game = event(1, 33, WINDOW.start);
    let other = Event {
        subject: Subject::Restricted,
        process: Some(41),
        sha256: Some([0xAB; 32]),
        ..game.clone()
    };
    let observation = sysmon(vec![game.clone(), other.clone()]);
    assert_eq!(observation, sysmon(vec![other, game]));
    assert_eq!(observation.issue, Some(Issue::Malformed));
    assert_eq!(observation.reference(), None);
    assert_ne!(observation.outcome(), Outcome::Red);
}

#[test]
fn case_16_malformed_imports_and_visible_changes_cannot_override_the_evidence() {
    let r = setup();
    let doc = round_trip(&r);
    let damaged = |bytes: &[u8]| {
        assert_eq!(
            read(bytes, CODE, Mode::Setup, Game::Warzone, r.finish),
            Err(Reject::Damaged)
        )
    };
    for data in [
        &b""[..],
        &[0xff, 0xfe, 0x00],
        &vec![b' '; receipt::MAX_REPORT + 1],
        b"DEMO\n",
        b"\0",
    ] {
        damaged(data);
    }
    for i in 0..doc.len() {
        damaged(&doc.as_bytes()[..i]);
    }
    let mut bytes = doc.as_bytes().to_vec();
    for i in 0..bytes.len() {
        bytes[i] ^= 1;
        damaged(&bytes);
        bytes[i] ^= 1;
    }
    let (body, _) = doc.rsplit_once("SHA256 ").unwrap();
    for edited in [
        format!("DEMO\r\n{body}"),
        body.replace("GREEN", "RED"),
        body.replace("Tpm OK 0 V2", "Tpm OK 0 Absent"),
        body.replace(
            "SecureBoot OK 0 1",
            "SecureBoot OK 0 1\r\nSecureBoot OK 0 1",
        ),
        body.replace("No flags", "<img src='file:///example'>"),
        body.replace("\r\n", "\n"),
        body.replace(Game::Warzone.profile(), "UNKNOWN"),
        body.replace("MC2 ", "MC1 "),
        body.replace("MC2 ", "MC2 \0"),
        format!("{body}--- Checked observations v2 ---\r\n"),
    ] {
        assert_ne!(edited, body);
        // Even a recalculated checksum must not rescue inconsistent prose,
        // hostile formatting, duplicate rows, or an unknown grammar.
        let hash = receipt::digest(edited.as_bytes()).unwrap();
        damaged(format!("{edited}SHA256 {hash}\r\n").as_bytes());
    }
}

#[test]
fn bounded_canonical_grammar_rejects_impossible_counts_and_outside_timestamps() {
    for invalid in [
        "Firmware OK 0 -",
        "Firmware OK 0 Uefi ",
        "Firmware OK 0 Bios extra",
        "SecureBoot OK 0 2",
        "Tpm OK 00 V2",
        "Tpm OK +0 V2",
        "File OK 0 Embedded 65535",
        "File OK 1 Embedded 0",
        "Defender OK 0 0 1 0",
        "Integrity OK 1 0 0 1",
        "Integrity OK 2 1 1 1",
        "Sysmon OK 1 0 0 1 0 0 0 0 0 0 0 0 0",
        "Sysmon OK 2 1 0 0 0 0 1 0 0 0 0 0 0",
        "Sysmon OK 0 0 0 0 0 0 0 0 0 0 0 1 0",
        "Integrity OK 10001 0 0 0",
        "Integrity OK 4294967296 0 0 0",
        "Firmware OK 0 Uｅfi",
        "Firmware OK 0 Uefi\r\nTpm OK 0 V2",
        "Tpm Denied 1 -",
        "Tpm Cancelled 0 -",
    ] {
        assert_eq!(decode(invalid, Some(WINDOW)), None, "{invalid}");
    }
    assert_eq!(decode("Integrity OK 0 0 0 0", None), None);
    for time in [WINDOW.start - 1, WINDOW.end, i64::MAX, i64::MIN] {
        assert_eq!(
            decode(&format!("Defender OK 1 1 0 {time}"), Some(WINDOW)),
            None
        );
    }
    let mut r = match_review();
    r.scope.integrity = true;
    r.items[3].examined = MAX_RECORDS as u32;
    r.items.push(Observation {
        check: Check::Integrity,
        examined: 1,
        issue: None,
        value: Value::Decisions {
            links: PolicyLinks::default(),
            audits: 1,
            blocks: 0,
            details: 0,
        },
    });
    assert!(render(&r).is_none());
    r.items[3].examined -= 1;
    round_trip(&r);
    r.scope.window = Some(Window {
        start: NOW - MAX_WINDOW - 1,
        end: NOW,
    });
    assert!(render(&r).is_none());
}

#[test]
fn seven_checks_fit_redacted_report_and_round_trip_independent_timeline() {
    let mut r = match_review();
    r.scope.integrity = true;
    r.scope.defender = true;
    r.scope.file = true;
    r.items[3] = Observation::journal_for(
        &Batch::empty(Source::Sysmon),
        WINDOW,
        Some([0xa5; 32]),
        false,
    );
    r.items.extend([
        Observation {
            check: Check::Integrity,
            issue: None,
            examined: 3,
            value: Value::Decisions {
                links: PolicyLinks {
                    compared: true,
                    ..Default::default()
                },
                audits: 1,
                blocks: 1,
                details: 1,
            },
        },
        Observation {
            check: Check::Defender,
            issue: None,
            examined: 2,
            value: Value::Defender {
                alerts: 1,
                labels: 1,
                drivers: DriverSignals::default(),
                responses: 1,
                first: Some(WINDOW.end - 1),
            },
        },
        file(Signature::Catalog, None),
    ]);
    assert_eq!(r.outcome(), Outcome::Review);
    let doc = round_trip(&r);
    assert!(doc.contains("Allow") && doc.contains("prevented action"));
    for o in &r.items {
        assert_eq!(decode(&encode(o), r.scope.window), Some(*o));
    }
    assert!(!doc.contains("C:\\"));
    assert!(!doc.contains("http"));
    assert!(!doc.contains("ProcessGuid"));
    assert!(!doc.contains("CommandLine"));
}

fn second() -> Report {
    let mut other = match_review();
    other.scope.mode = Mode::Second;
    other.items = vec![Observation::journal_for(
        &Batch::empty(Source::Sysmon),
        WINDOW,
        None,
        true,
    )];
    other
}

#[test]
fn paired_roles_share_exact_code_profile_and_window_no_combined_verdict() {
    use receipt::{PairReject::*, pair};
    let r = match_review();
    let mut other = second();
    let doc = round_trip(&other);
    assert!(!doc.contains("Boot mode") && !doc.contains("Code Integrity"));
    assert_eq!(other.outcome(), Outcome::Incomplete);
    assert_eq!(pair(&r, doc.as_bytes(), r.finish), Ok(other.clone()));
    assert_eq!(pair(&r, &[], r.finish), Err(Invalid));
    assert_eq!(pair(&r, round_trip(&r).as_bytes(), r.finish), Err(Session));
    assert_eq!(pair(&other, doc.as_bytes(), r.finish), Err(Session));
    assert_eq!(pair(&r, doc.as_bytes(), r.finish - 1), Err(Clock));
    assert_eq!(pair(&r, doc.as_bytes(), r.finish + MAX_AGE + 1), Err(Clock));
    let mut changed = other.clone();
    changed.code = "RUN125".into();
    assert_eq!(
        pair(&r, render(&changed).unwrap().as_bytes(), r.finish),
        Err(Session)
    );
    changed = other.clone();
    changed.scope.game = Game::Overwatch;
    assert_eq!(
        pair(&r, round_trip(&changed).as_bytes(), r.finish),
        Err(Session)
    );
    changed = other.clone();
    changed.scope.window.as_mut().unwrap().start += 1;
    assert_eq!(
        pair(&r, round_trip(&changed).as_bytes(), r.finish),
        Err(Session)
    );
    changed = other.clone();
    changed.clock_shift = true;
    assert_eq!(
        pair(&r, round_trip(&changed).as_bytes(), r.finish),
        Err(Clock)
    );
    other.start += 900;
    other.finish += 900;
    assert_eq!(
        pair(&r, round_trip(&other).as_bytes(), other.finish),
        Ok(other.clone())
    );
    other.start += 1;
    other.finish += 1;
    assert_eq!(
        pair(&r, round_trip(&other).as_bytes(), other.finish),
        Err(Clock)
    );
    other.scope.integrity = true;
    assert!(!other.scope.validate(other.start));
    assert!(!valid_report(&other));
}

#[test]
fn second_pc_starts_cannot_contain_primary_activity_and_missing_logs_stay_incomplete() {
    let mut r = second();
    r.items[0] = Observation::absent(Check::Starts, Issue::Missing);
    assert_eq!(r.outcome(), Outcome::Incomplete);
    round_trip(&r);
    r.items[0].check = Check::Sysmon;
    assert!(!valid_report(&r));
    let mut fake = sysmon(vec![event(1, 1, WINDOW.start)]);
    fake.check = Check::Starts;
    assert_eq!(decode(&encode(&fake), Some(WINDOW)), None);
    let mut b = Batch::empty(Source::Sysmon);
    b.examined = 1;
    b.starts_seen = 1;
    b.comparable = 1;
    b.events = vec![Event {
        subject: Subject::Restricted,
        sha256: Some(matchcheck::indicators::hashes()[11]),
        ..event(1, 12, WINDOW.start)
    }];
    r.items[0] = Observation::journal_for(&b, WINDOW, None, true);
    let report = round_trip(&r);
    assert!(report.contains("AC-012") && r.outcome() == Outcome::Red);
    b.issue = Some(Issue::Truncated);
    r.items[0] = Observation::journal_for(&b, WINDOW, None, true);
    assert_eq!(r.outcome(), Outcome::Review);
    round_trip(&r);
}

fn chosen(events: Vec<Event>) -> Report {
    let mut r = match_review();
    let mut batch = Batch::empty(Source::Sysmon);
    batch.examined = events.len();
    batch.starts_seen = events.iter().filter(|e| e.id == 1).count();
    batch.comparable = events
        .iter()
        .filter(|e| e.id == 1 && e.sha256.is_some())
        .count();
    batch.image_comparable = events
        .iter()
        .filter(|e| e.id == 7 && e.sha256.is_some())
        .count();
    batch.driver_comparable = events
        .iter()
        .filter(|e| e.id == 6 && e.sha256.is_some())
        .count();
    batch.events = events;
    r.scope.file = true;
    r.items[3] = Observation::journal_for(&batch, WINDOW, Some([0xa5; 32]), false);
    r.items.push(file(Signature::Embedded, None));
    r
}

fn links(r: &Report) -> matchcheck::links::Links {
    let Value::Activity(a) = r.items[3].value else {
        panic!("expected activity")
    };
    a.links
}

#[test]
fn chosen_file_activity_cannot_be_inferred_from_a_name_or_clock_alone() {
    let t = WINDOW.start;
    let launch = event(1, 1, t);
    let foreign = Event {
        process: Some(33),
        subject: Subject::Restricted,
        sha256: Some([0xa5; 32]),
        ..event(1, 2, t + 1)
    };
    let open = event(10, 3, t + 2);
    let thread = event(8, 4, t + 3);
    let module = Event {
        sha256: Some([0xa5; 32]),
        ..event(7, 5, t + 4)
    };
    let exit = event(5, 6, t + 5);
    let full = chosen(vec![
        thread.clone(),
        module.clone(),
        foreign.clone(),
        exit.clone(),
        open.clone(),
        launch.clone(),
        thread.clone(),
    ]);
    let l = links(&full);
    assert_eq!(
        (
            l.file_starts,
            l.file_modules,
            l.file_opens,
            l.file_threads,
            l.chains
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(l.first, Some(t + 1));
    assert_eq!(
        l.game,
        Some(Window {
            start: t,
            end: t + 5
        })
    );
    let doc = round_trip(&full);
    assert!(!doc.contains(&"a5".repeat(32)) && !doc.contains("ProcessGuid"));
    assert_eq!(full.outcome(), Outcome::Review);
    let mut missing = full.clone();
    missing.scope.file = false;
    missing.items.pop();
    assert!(!valid_report(&missing));
    // An allowed observer or overlay loading a module or opening a handle
    // without a thread never becomes a review lead on that basis.
    let benign = chosen(vec![launch.clone(), module, open.clone(), foreign.clone()]);
    assert_eq!(benign.outcome(), Outcome::Incomplete);
    round_trip(&benign);
    for changed in [
        Event {
            actor: Some(34),
            ..thread.clone()
        },
        Event {
            at: t + 1,
            ..thread.clone()
        },
        Event {
            at: t + 6,
            ..thread.clone()
        },
        Event {
            actor: None,
            ..thread.clone()
        },
        Event {
            actor: Some(7),
            ..thread.clone()
        },
        Event {
            process: Some(8),
            ..thread.clone()
        },
    ] {
        let mixed = chosen(vec![
            launch.clone(),
            foreign.clone(),
            open.clone(),
            changed,
            exit.clone(),
        ]);
        assert_eq!((links(&mixed).file_threads, links(&mixed).chains), (0, 0));
        round_trip(&mixed);
    }
    let amb = chosen(vec![
        launch.clone(),
        foreign.clone(),
        Event {
            record: 99,
            ..foreign.clone()
        },
        open.clone(),
        thread.clone(),
    ]);
    assert_eq!(links(&amb).file_starts, 0);
    assert_eq!(links(&amb).file_threads, 0);
    round_trip(&amb);
    let conflicted = chosen(vec![
        launch,
        foreign,
        open,
        thread.clone(),
        Event {
            at: t + 7,
            ..thread
        },
    ]);
    assert_eq!(links(&conflicted).file_threads, 0);
    assert_eq!(conflicted.items[3].issue, Some(Issue::Malformed));
    round_trip(&conflicted);
}

#[test]
fn defender_bounded_label_set_and_single_game_lifetime_are_required() {
    use matchcheck::catalog::{LABELS, MASK};
    let t = WINDOW.start;
    let mut r = match_review();
    r.scope.defender = true;
    r.items[3] = sysmon(vec![event(1, 1, t + 1), event(5, 2, t + 10)]);
    let defender = |when| Observation {
        check: Check::Defender,
        examined: LABELS.len() as u32,
        issue: None,
        value: Value::Defender {
            alerts: LABELS.len() as u32,
            responses: 0,
            labels: MASK,
            drivers: DriverSignals::default(),
            first: Some(when),
        },
    };
    r.items.push(defender(t + 2));
    let doc = round_trip(&r);
    assert!(LABELS.iter().all(|(label, _)| doc.contains(label)));
    assert!(doc.contains("between one game start"));
    for (when, phrase) in [
        (t, "outside"),
        (t + 1, "boundary"),
        (t + 10, "boundary"),
        (t + 11, "outside"),
    ] {
        r.items[4] = defender(when);
        assert!(round_trip(&r).contains(phrase));
    }
    for other in [event(1, 3, t + 4), event(5, 3, t + 12), event(4, 3, t + 3)] {
        r.items[3] = sysmon(vec![event(1, 1, t + 1), event(5, 2, t + 10), other]);
        assert!(round_trip(&r).contains("No reliable single"));
    }
    for (count, bits) in [(1, 0), (0, 1), (1, 3), (1, 1 << 15)] {
        assert_eq!(
            decode(
                &format!("Defender OK 10 {count} 0 {t} {bits} 0 0 0"),
                Some(WINDOW)
            ),
            None
        );
    }
}

#[test]
fn driver_actions_are_distinct_and_never_promoted_to_cheating() {
    let t = WINDOW.start;
    let drv = Event {
        subject: Subject::Unknown,
        process: None,
        sha256: Some([0xa5; 32]),
        ..event(6, 27, t)
    };
    let mut r = chosen(vec![drv.clone(), drv]);
    let l = links(&r);
    assert_eq!(
        (
            l.file_drivers,
            l.driver_comparable,
            l.file_starts,
            l.file_modules
        ),
        (1, 1, 0, 0)
    );
    assert_eq!(r.outcome(), Outcome::Incomplete);
    let doc = round_trip(&r);
    assert!(doc.contains("system driver loads 1"));
    r.scope.defender = true;
    let alert = |blocks, audits| Observation {
        check: Check::Defender,
        examined: 1,
        issue: None,
        value: Value::Defender {
            alerts: 0,
            responses: 0,
            labels: 0,
            first: None,
            drivers: DriverSignals {
                blocks,
                audits,
                first: Some(t),
            },
        },
    };
    r.items.insert(4, alert(0, 1));
    assert_eq!(r.outcome(), Outcome::Incomplete);
    round_trip(&r);
    r.items[4] = alert(1, 0);
    assert_eq!(r.outcome(), Outcome::Review);
    assert!(round_trip(&r).contains("blocks 1, audits 0"));
    r.items[4] = alert(1, 1);
    assert!(render(&r).is_none());
    for impossible in [
        format!("0 0 {t}"),
        "1 0 0".into(),
        format!("0 1 {}", WINDOW.end),
    ] {
        assert_eq!(
            decode(&format!("Defender OK 1 0 0 0 0 {impossible}"), Some(WINDOW)),
            None
        );
    }
}

#[test]
fn conflicting_process_guid_is_a_gap_even_for_a_security_digest() {
    let t = WINDOW.start;
    let item = Event {
        subject: Subject::Restricted,
        sha256: Some(matchcheck::indicators::hashes()[0]),
        ..event(1, 1, t)
    };
    let evidence = sysmon(vec![
        item.clone(),
        Event {
            record: 2,
            at: t + 1,
            ..item
        },
    ]);
    assert_eq!(evidence.issue, Some(Issue::Malformed));
    assert_eq!(evidence.reference(), None);
    assert_eq!(evidence.outcome(), Outcome::Incomplete);
    let mut r = match_review();
    r.items[3] = evidence;
    round_trip(&r);
}

#[test]
fn two_pc_comparison_never_equates_a_shared_alert_name_to_a_file() {
    let mut a = match_review();
    let mut b = second();
    for r in [&mut a, &mut b] {
        r.scope.defender = true;
        r.items.push(Observation {
            check: Check::Defender,
            examined: 2,
            issue: None,
            value: Value::Defender {
                alerts: 2,
                labels: 3,
                responses: 0,
                first: Some(WINDOW.start),
                drivers: DriverSignals::default(),
            },
        });
    }
    let msg = a.shared_references(&receipt::pair(&a, round_trip(&b).as_bytes(), b.finish).unwrap());
    assert!(msg.contains('2') && msg.contains("cannot identify"));
    b.items[1].issue = Some(Issue::Truncated);
    assert!(a.shared_references(&b).contains("unavailable"));
    for r in [&mut a, &mut b] {
        r.scope.file = true;
        r.items.push(file(Signature::Unsigned, Some(1)));
        r.items.iter_mut().for_each(|o| {
            if let Value::Activity(ref mut activity) = o.value {
                activity.links.compared = true
            }
        });
        round_trip(r);
    }
    assert!(a.shared_references(&b).contains("AC-001"));
}

#[test]
fn policy_comparison_survives_absent_sysmon_and_carries_only_counts() {
    let mut r = setup();
    r.scope.mode = Mode::Match;
    r.scope.integrity = true;
    r.scope.file = true;
    r.scope.window = Some(WINDOW);
    let selected = Some([0x47; 32]);
    let mut b = Batch::empty(Source::CodeIntegrity);
    let t = WINDOW.start;
    for (i, (id, sha256)) in [(3076, selected), (3077, selected), (3077, None)]
        .into_iter()
        .enumerate()
    {
        b.events.push(Event {
            version: 5,
            sha256,
            ..event(id, i as u64 + 1, t + i as i64)
        });
    }
    b.examined = b.events.len();
    b.policy_comparable = 2;
    r.items
        .push(Observation::journal_for(&b, WINDOW, selected, false));
    r.items.push(file(Signature::Catalog, None));
    let doc = round_trip(&r);
    assert!(doc.contains("Selected file matches in 1 audits and 1 blocks."));
    assert!(!doc.contains(&"47".repeat(32)));
    assert_eq!(r.outcome(), Outcome::Review);
    // A code integrity block alone cannot become a security fingerprint verdict.
    r.items[3] = Observation::journal_for(&b, WINDOW, Some([0x48; 32]), false);
    assert!(round_trip(&r).contains("0 audits and 0 blocks"));
    r.items.pop();
    r.scope.file = false;
    assert!(!receipt::valid_report(&r));
    for bad in [
        format!("Integrity OK 1 1 0 0 0 1 1 0 {t}"),
        format!("Integrity OK 1 0 1 0 1 1 1 0 {t}"),
        "Integrity OK 1 0 1 0 1 1 0 1 0".into(),
    ] {
        assert!(decode(&bad, Some(WINDOW)).is_none());
    }
}
