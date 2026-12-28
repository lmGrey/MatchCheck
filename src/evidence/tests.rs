//! Entirely artificial records, no installed game, event channel or live clock.
use super::*;

const MATCH: Window = Window {
    start: 100,
    end: 200,
};
const TEST_RULE: Rule = Rule {
    id: 12,
    version: 2,
    valid: MATCH,
    sha256: [0x42; 32],
    approved: true,
    needs_confirmation: false,
};

fn event(id: u16, record: u64, at: i64) -> Event {
    Event {
        id,
        at,
        record,
        version: 1,
        subject: Subject::Game,
        process: Some(111),
        actor: None,
        activity: None,
        sha256: None,
    }
}

fn restricted() -> Event {
    Event {
        process: Some(222),
        subject: Subject::Restricted,
        sha256: Some(TEST_RULE.sha256),
        ..event(1, 2, 150)
    }
}

fn log(events: Vec<Event>) -> Batch {
    Batch {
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
        coverage_known: true,
    }
}

fn sys(events: Vec<Event>) -> Assessment {
    assess(&log(events), MATCH, &[TEST_RULE], Some(0))
}

#[test]
fn scoped_start_is_exact_but_does_not_require_an_independent_channel() {
    let complete = sys(vec![event(1, 1, 110), restricted()]);
    assert_eq!(complete.starts, 2);
    assert_eq!(
        complete.exact,
        Some(Exact {
            at: 150,
            rule_id: 12,
            version: 2
        })
    );
    assert!(!complete.gap);
    assert_eq!(complete.lead, None);
    let unrelated = assess(
        &Batch::empty(Source::CodeIntegrity),
        MATCH,
        &[TEST_RULE],
        Some(0),
    );
    assert!(unrelated.gap);
    assert!(unrelated.exact.is_none());
    assert!(complete.exact.is_some());
}

#[test]
fn weak_or_non_execution_identity_is_never_a_match() {
    for observation in [
        Event {
            sha256: None,
            ..restricted()
        },
        Event {
            sha256: Some([0x41; 32]),
            ..restricted()
        },
        Event {
            sha256: Some({
                let mut hash = TEST_RULE.sha256;
                hash[31] ^= 1;
                hash
            }),
            ..restricted()
        },
        Event {
            process: Some(0),
            ..restricted()
        },
        Event {
            process: None,
            ..restricted()
        },
        Event {
            subject: Subject::Unknown,
            ..restricted()
        },
        Event {
            id: 6,
            ..restricted()
        },
        Event {
            id: 7,
            ..restricted()
        },
        Event {
            id: 10,
            ..restricted()
        },
    ] {
        assert!(sys(vec![event(1, 1, 110), observation]).exact.is_none());
    }
    let missing = sys(vec![
        event(1, 1, 110),
        Event {
            sha256: None,
            ..restricted()
        },
    ]);
    assert_eq!(missing.gap_reason, Some(Gap::MissingIdentity));
    assert!(missing.lead.is_none());
}

#[test]
fn reject_unapproved_expired_or_conflicting_rules() {
    let batch = log(vec![event(1, 1, 110), restricted()]);
    for rules in [
        vec![],
        vec![Rule {
            approved: false,
            ..TEST_RULE
        }],
        vec![Rule {
            valid: Window { end: 199, ..MATCH },
            ..TEST_RULE
        }],
        vec![Rule {
            valid: Window {
                start: 101,
                ..MATCH
            },
            ..TEST_RULE
        }],
        vec![Rule {
            version: 0,
            ..TEST_RULE
        }],
        vec![Rule {
            sha256: [0; 32],
            ..TEST_RULE
        }],
        vec![TEST_RULE, Rule { id: 2, ..TEST_RULE }],
        vec![
            TEST_RULE,
            Rule {
                sha256: [2; 32],
                ..TEST_RULE
            },
        ],
    ] {
        let result = assess(&batch, MATCH, &rules, Some(0));
        assert_eq!(result.gap_reason, Some(Gap::InvalidRule));
        assert!(result.exact.is_none() && result.lead.is_none());
    }
}

#[test]
fn clock_alignment_is_bounded_and_half_open_even_at_integer_limits() {
    let check = |at, clock| {
        let batch = log(vec![event(1, 1, 110), Event { at, ..restricted() }]);
        assess(&batch, MATCH, &[TEST_RULE], clock)
    };
    assert!(check(100, Some(0)).exact.is_some());
    assert!(check(199, Some(0)).exact.is_some());
    for at in [99, 200] {
        let result = check(at, Some(0));
        assert!(result.exact.is_none() && result.lead.is_none() && !result.gap);
    }
    for result in [check(100, Some(1)), check(199, Some(1)), check(150, None)] {
        assert!(result.gap && result.exact.is_none());
        assert_eq!(result.lead, Some(Lead::AmbiguousExecution));
    }
    let bounds = Window {
        start: i64::MIN,
        end: i64::MAX,
    };
    assert!(!aligned(i64::MIN, bounds, 1));
    assert!(!aligned(i64::MAX - 1, bounds, 1));
    assert!(aligned(0, bounds, u32::MAX));
    let invalid = assess(&log(vec![]), Window { start: 5, end: 5 }, &[], None);
    assert_eq!(invalid.gap_reason, Some(Gap::InvalidWindow));
}

#[test]
fn gaps_alone_and_partial_hits_have_different_interpretations() {
    for issue in [
        None,
        Some(Issue::Denied),
        Some(Issue::Truncated),
        Some(Issue::TimedOut),
    ] {
        let uncertain = |events| {
            let batch = Batch {
                issue,
                coverage_known: issue.is_some(),
                ..log(events)
            };
            assess(&batch, MATCH, &[TEST_RULE], Some(0))
        };
        let gap = uncertain(vec![event(1, 1, 110)]);
        assert!(gap.gap && gap.exact.is_none() && gap.lead.is_none());
        let hit = uncertain(vec![event(1, 1, 110), restricted()]);
        assert!(hit.gap && hit.exact.is_none());
        assert_eq!(hit.lead, Some(Lead::AmbiguousExecution));
    }
    let cancelled = Batch {
        issue: Some(Issue::Cancelled),
        ..log(vec![restricted()])
    };
    let result = assess(&cancelled, MATCH, &[TEST_RULE], Some(0));
    assert_eq!(result.starts, 0);
    assert!(result.exact.is_none() && result.lead.is_none());
}

#[test]
fn repeated_records_never_supply_independent_confirmation() {
    let batch = log(vec![event(1, 1, 110), restricted(), restricted()]);
    let rule = Rule {
        needs_confirmation: true,
        ..TEST_RULE
    };
    let result = assess(&batch, MATCH, &[rule], Some(0));
    assert_eq!(result.duplicates, 1);
    assert_eq!(result.starts, 2);
    assert!(!result.gap && result.exact.is_none());
    assert_eq!(result.lead, Some(Lead::NeedsConfirmation));
    assert_eq!(result.lead_at, Some(150));
}

#[test]
fn conflict_discards_both_versions_regardless_of_delivery_order() {
    let mut events = vec![
        event(1, 1, 110),
        restricted(),
        restricted(),
        event(5, 2, 175),
    ];
    let forward = sys(events.clone());
    events.reverse();
    assert_eq!(forward, sys(events));
    assert_eq!(forward.gap_reason, Some(Gap::RecordConflict));
    assert_eq!(forward.starts, 1);
    assert_eq!(forward.exits, 0);
    assert!(forward.exact.is_none() && forward.lead.is_none());
}

#[test]
fn driver_load_image_load_and_handle_open_are_not_injection_claims() {
    let result = sys(vec![
        event(5, 5, 190),
        Event {
            actor: Some(500),
            ..event(10, 4, 180)
        },
        event(7, 3, 155),
        Event {
            subject: Subject::Unknown,
            process: None,
            ..event(6, 2, 125)
        },
        event(1, 1, 110),
    ]);
    assert_eq!(
        result,
        Assessment {
            starts: 1,
            exits: 1,
            image_loads: 1,
            driver_loads: 1,
            process_opens: 1,
            ..Assessment::default()
        }
    );
}

#[test]
fn review_requires_distinct_actor_and_active_target_instance() {
    let thread = Event {
        actor: Some(500),
        ..event(8, 3, 150)
    };
    let start = event(1, 1, 110);
    for invalid in [
        Event {
            actor: None,
            ..thread.clone()
        },
        Event {
            actor: Some(111),
            ..thread.clone()
        },
        Event {
            process: Some(222),
            ..thread.clone()
        },
        Event {
            at: 109,
            ..thread.clone()
        },
        Event {
            at: 181,
            ..thread.clone()
        },
    ] {
        let result = sys(vec![start.clone(), event(5, 4, 180), invalid]);
        assert!(result.gap && result.lead.is_none() && result.exact.is_none());
    }
    let claimed_twice = sys(vec![start.clone(), event(1, 2, 120), thread.clone()]);
    assert_eq!(claimed_twice.gap_reason, Some(Gap::MissingLifetime));
    assert!(claimed_twice.lead.is_none());
    let result = sys(vec![thread.clone(), start.clone()]);
    assert_eq!(result.lead, Some(Lead::RemoteThread));
    assert_eq!(result.lead_at, Some(150));
    let both = sys(vec![start, event(25, 5, 170), thread]);
    assert_eq!(both.lead, Some(Lead::ImageAlert));
    assert_eq!(both.remote_threads, 1);
    assert_eq!(both.image_alerts, 1);
    assert!(both.exact.is_none());
}

#[test]
fn actor_known_to_have_exited_and_post_exit_alert_do_not_join() {
    let result = sys(vec![
        event(1, 1, 110),
        Event {
            process: Some(500),
            ..event(1, 2, 120)
        },
        Event {
            process: Some(500),
            ..event(5, 3, 125)
        },
        Event {
            actor: Some(500),
            ..event(8, 4, 130)
        },
        Event {
            process: Some(500),
            ..event(25, 5, 131)
        },
    ]);
    assert_eq!(result.gap_reason, Some(Gap::MissingLifetime));
    assert_eq!(result.remote_threads + result.image_alerts, 0);
    assert!(result.lead.is_none());
}

#[test]
fn actorless_game_events_never_join_to_a_nearby_process_by_time() {
    let result = sys(vec![
        event(1, 1, 110),
        Event {
            process: None,
            ..event(25, 2, 110)
        },
        Event {
            process: None,
            ..event(7, 3, 110)
        },
    ]);
    assert_eq!(result.gap_reason, Some(Gap::MissingLifetime));
    assert_eq!(result.image_alerts + result.image_loads, 0);
    assert!(result.lead.is_none());
}

#[test]
fn service_notices_are_coverage_only_and_bound_work() {
    let mut batch = log(vec![
        event(1, 1, 110),
        event(4, 2, 115),
        event(16, 3, 120),
        event(255, 4, 125),
    ]);
    let out = assess(&batch, MATCH, &[], Some(0));
    assert_eq!(out.gap_reason, Some(Gap::LoggingChanged));
    assert_eq!(
        (out.service_changes, out.config_changes, out.errors),
        (1, 1, 1)
    );
    assert!(out.lead.is_none() && out.exact.is_none());
    batch.examined = MAX_RECORDS + 1;
    assert_eq!(
        assess(&batch, MATCH, &[], Some(0)).gap_reason,
        Some(Gap::LimitExceeded)
    );
    assert_eq!(sys(vec![]).gap_reason, Some(Gap::NoGameContext));
}

#[test]
fn app_control_decisions_and_signature_details_are_not_executions() {
    let ci = |id, record, activity| Event {
        activity: Some(activity),
        process: None,
        subject: if id == 3089 {
            Subject::Unknown
        } else {
            Subject::Game
        },
        ..event(id, record, 120)
    };
    let batch = Batch {
        source: Source::CodeIntegrity,
        ..log(vec![
            ci(3089, 3, 77),
            ci(3089, 4, 77),
            ci(3089, 4, 77),
            ci(3089, 5, 88),
            ci(3077, 1, 77),
            ci(3076, 2, 99),
        ])
    };
    let out = assess(&batch, MATCH, &[TEST_RULE], Some(0));
    assert_eq!(
        out,
        Assessment {
            audits: 1,
            blocks: 1,
            signatures: 2,
            decisions_with_details: 1,
            duplicates: 1,
            ..Assessment::default()
        }
    );
    let wrong_provider = Batch {
        source: Source::CodeIntegrity,
        ..log(vec![restricted()])
    };
    let invalid = assess(&wrong_provider, MATCH, &[TEST_RULE], Some(0));
    assert_eq!(invalid.gap_reason, Some(Gap::Malformed));
    assert!(invalid.exact.is_none());
}
