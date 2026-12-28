//! Run coordinator. A session is immutable once the player consents. The UI
//! owns the cancellation token and observes progress through a local channel.
use crate::{calendar, checks::*, isolate, model::*, receipt};
#[cfg(not(feature = "ui-harness"))]
use crate::{filecheck, indicators, platform};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    time::{Duration, Instant},
};

pub struct Request {
    pub code: String,
    pub scope: Scope,
    pub file: Option<PathBuf>,
    pub permission: bool,
    pub sharing_only_window: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Declined,
    Elevated,
    Platform,
    Game,
    Uncertain,
    Invalid,
    Cancelled,
    Worker,
    Stale,
    Timeout,
}
impl Stop {
    pub fn message(self) -> &'static str {
        match self {
            Self::Declined => "Confirm permission, game status and sharing scope before running.",
            Self::Elevated => {
                "This check needs a standard Windows session. Administrator runs are disabled."
            }
            Self::Platform => {
                "This build supports Windows 11 on x64 PCs. Use the referee worksheet instead."
            }
            Self::Game => {
                "A game or launcher may be open. No result. Follow event instructions before retrying."
            }
            Self::Uncertain => {
                "Could not confirm a standard session or closed game. No result. Use the worksheet."
            }
            Self::Invalid => "Check the six-character code, selected sources and UTC time window.",
            Self::Cancelled => "Check cancelled. No result or report was kept.",
            Self::Worker => "The check could not finish. No result. Keep system protections on.",
            Self::Stale => {
                "The profile is outside its review period. Check the clock and use an approved current build."
            }
            Self::Timeout => {
                "Time limit reached before the final game check. No result. Try a smaller scope."
            }
        }
    }
}
impl Request {
    pub fn validate(&self, now: i64) -> Result<(), Stop> {
        if !self.permission || !self.sharing_only_window {
            return Err(Stop::Declined);
        }
        if !calendar::current(now) {
            return Err(Stop::Stale);
        }
        if !valid_code(&self.code)
            || !self.scope.validate(now)
            || self.scope.file != self.file.is_some()
        {
            return Err(Stop::Invalid);
        }
        Ok(())
    }
}
pub enum Update {
    Progress { check: Check, completed: usize },
    Finished(Result<Report, Stop>),
}
pub struct Running {
    budget: Arc<Budget>,
    interrupt: Arc<isolate::Interrupt>,
    pub updates: Receiver<Update>,
    pub started: i64,
    pub total: usize,
    pub timer: Instant,
}
impl Running {
    pub fn cancel(&self) {
        self.budget.cancel();
        self.interrupt.cancel();
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.cancel();
    }
}
pub fn launch(request: Request) -> Result<Running, Stop> {
    let started = calendar::now();
    request.validate(started)?;
    let timer = Instant::now();
    let budget = Arc::new(Budget::new(Duration::from_secs(MAX_SECONDS)));
    let local = Arc::clone(&budget);
    let interrupt = Arc::new(isolate::Interrupt::default());
    let signal = Arc::clone(&interrupt);
    let total = request.scope.checks().len();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("coordinator".into())
        .spawn(move || {
            let result = run(
                request,
                started,
                timer,
                &local,
                &signal,
                |msg| {
                    let _ = tx.send(msg);
                },
                gate,
            );
            let _ = tx.send(Update::Finished(result));
        })
        .map_err(|_| Stop::Worker)?;
    Ok(Running {
        budget,
        interrupt,
        updates: rx,
        started,
        total,
        timer,
    })
}

#[cfg(not(feature = "ui-harness"))]
pub fn local_session() -> Result<(), Stop> {
    match platform::standard_user() {
        Ok(true) => Ok(()),
        Ok(false) => Err(Stop::Elevated),
        Err(Issue::Unsupported) => Err(Stop::Platform),
        Err(_) => Err(Stop::Uncertain),
    }
}
#[cfg(feature = "ui-harness")]
pub fn local_session() -> Result<(), Stop> {
    Ok(())
}
#[cfg(not(feature = "ui-harness"))]
fn gate(budget: &Budget) -> Result<(), Stop> {
    local_session()?;
    match platform::game_running(PAUSE_ON, budget) {
        Ok(false) => Ok(()),
        Ok(true) => Err(Stop::Game),
        Err(Issue::Cancelled) => Err(Stop::Cancelled),
        Err(_) => Err(Stop::Uncertain),
    }
}
#[cfg(feature = "ui-harness")]
fn gate(_: &Budget) -> Result<(), Stop> {
    Ok(())
}

fn run(
    request: Request,
    started: i64,
    timer: Instant,
    budget: &Budget,
    interrupt: &isolate::Interrupt,
    progress: impl Fn(Update),
    mut gate: impl FnMut(&Budget) -> Result<(), Stop>,
) -> Result<Report, Stop> {
    gate(budget)?;
    let mut checks = request.scope.checks();
    let link = (request.scope.sysmon || request.scope.integrity) && request.scope.file;
    if link {
        // The path goes to the file worker only. The log worker receives a
        // transient exact hash over a private, anonymous pipe. No disk cache.
        let file = checks.pop().ok_or(Stop::Invalid)?;
        if file != Check::File {
            return Err(Stop::Invalid);
        }
        checks.insert(
            if request.scope.mode == Mode::Second {
                0
            } else {
                3
            },
            file,
        );
    }
    let mut selection: Option<String> = None;
    let mut items = Vec::new();
    let mut left = MAX_RECORDS;
    let mut last_guard = Instant::now();
    let mut timed_out = false;
    for &check in &checks {
        if budget.check() == Err(Issue::Cancelled) {
            return Err(Stop::Cancelled);
        }
        if timed_out || budget.check() == Err(Issue::TimedOut) {
            timed_out = true;
            items.push(Observation::absent(check, Issue::TimedOut));
            continue;
        }
        if check.is_log() && left == 0 {
            items.push(Observation::absent(check, Issue::Truncated));
            continue;
        }
        progress(Update::Progress {
            check,
            completed: items.len(),
        });
        let message = match check {
            Check::File => {
                let path = request
                    .file
                    .as_ref()
                    .and_then(|f| f.to_str())
                    .ok_or(Stop::Invalid)?;
                if path.contains(['\r', '\n', '\0']) || path.len() > 3000 {
                    return Err(Stop::Invalid);
                }
                if link {
                    format!("LinkFile\n{path}")
                } else {
                    format!("File\n{path}")
                }
            }
            c if c.is_log() => {
                let w = request.scope.window.ok_or(Stop::Invalid)?;
                // Reserve room for later sources even if the first channel is noisy.
                let remaining = checks[items.len()..].iter().filter(|c| c.is_log()).count();
                let cap = left.saturating_sub((remaining - 1) * 1000).max(1).min(left);
                let mut msg = format!(
                    "{c:?} {} {} {cap} {}",
                    w.start,
                    w.end,
                    request.scope.game.profile()
                );
                if matches!(c, Check::Sysmon | Check::Starts | Check::Integrity)
                    && let Some(ref digest) = selection
                {
                    msg.push(' ');
                    msg.push_str(digest);
                }
                msg
            }
            _ => format!("{check:?}"),
        };
        let mut stop = None;
        // Reserve the last second for the closing guard and local cleanup.
        let remaining = Duration::from_secs(MAX_SECONDS - 1).saturating_sub(timer.elapsed());
        let limit = remaining.min(Duration::from_secs(if check == Check::File {
            14
        } else if check.is_log() {
            8
        } else {
            3
        }));
        let answer = isolate::call_guarded(&message, limit, interrupt, || {
            budget.check()?;
            if last_guard.elapsed() >= Duration::from_millis(500) {
                if let Err(reason) = gate(budget) {
                    stop = Some(reason);
                    return Err(Issue::Cancelled);
                }
                last_guard = Instant::now();
            }
            Ok(())
        });
        if let Some(reason) = stop {
            return Err(reason);
        }
        let o = match answer {
            Ok(s) if s == "halt" => return Err(Stop::Uncertain),
            Ok(s) => {
                let answer = if check == Check::File && link {
                    let (observation, hash) = split_file_reply(&s)?;
                    selection = hash;
                    observation
                } else {
                    &s
                };
                receipt::decode(answer, request.scope.window)
                    .filter(|o| o.check == check)
                    .ok_or(Stop::Worker)?
            }
            Err(Issue::Cancelled) => return Err(Stop::Cancelled),
            Err(Issue::TimedOut) => {
                // Never start more record work when the previous worker's
                // exact consumption is unknown.
                if check.is_log() {
                    left = 0;
                }
                Observation::absent(check, Issue::TimedOut)
            }
            Err(_) => return Err(Stop::Worker),
        };
        left = left.checked_sub(o.examined as usize).ok_or(Stop::Worker)?;
        items.push(o);
    }
    if budget.check() == Err(Issue::Cancelled) {
        return Err(Stop::Cancelled);
    }
    // If the hard budget expired, do not claim any final guard succeeded.
    if budget.check().is_err() || timed_out {
        return Err(Stop::Timeout);
    }
    gate(budget)?;
    if budget.check() == Err(Issue::Cancelled) {
        return Err(Stop::Cancelled);
    }
    if budget.check().is_err() {
        return Err(Stop::Timeout);
    }
    let finish = calendar::now();
    if !calendar::current(finish) {
        return Err(Stop::Stale);
    }
    let expected = started + timer.elapsed().as_secs() as i64;
    let shifted = finish < started || expected.abs_diff(finish) > 2;
    if finish < started || finish - started > MAX_SECONDS as i64 + 3 {
        return Err(Stop::Uncertain);
    }
    if link {
        let order = request.scope.checks();
        items.sort_by_key(|o| order.iter().position(|id| *id == o.check));
    }
    let r = Report {
        code: request.code,
        scope: request.scope,
        start: started,
        finish,
        items,
        clock_shift: shifted,
    };
    if !receipt::valid_report(&r) {
        return Err(Stop::Worker);
    }
    Ok(r)
}

fn split_file_reply(s: &str) -> Result<(&str, Option<String>), Stop> {
    let (result, digest) = s.split_once('\n').unwrap_or((s, ""));
    match receipt::decode(result, None)
        .filter(|o| o.check == Check::File)
        .map(|o| o.value)
    {
        Some(Value::Unavailable) if !s.contains('\n') => Ok((s, None)),
        Some(Value::Binary { indicator, .. }) => {
            let h = crate::indicators::decode_sha256(digest).ok_or(Stop::Worker)?;
            if h == [0; 32] || crate::indicators::identify(&h) != indicator {
                return Err(Stop::Worker);
            }
            Ok((result, Some(digest.to_string())))
        }
        _ => Err(Stop::Worker),
    }
}

/// Only invoked inside an isolated worker after both ends validate their
/// scope. An untrusted file/log can never supply a command or a channel name.
#[cfg(not(feature = "ui-harness"))]
pub fn evaluate(message: &str) -> Result<String, Issue> {
    let budget = Budget::new(Duration::from_secs(MAX_SECONDS));
    if gate(&budget).is_err() || !calendar::current(calendar::now()) {
        return Ok("halt".into());
    }
    let item = match message {
        "Firmware" => direct(Check::Firmware, platform::firmware().map(Value::Firmware)),
        "Tpm" => direct(Check::Tpm, platform::tpm().map(Value::Tpm)),
        "SecureBoot" => direct(
            Check::SecureBoot,
            platform::secure_boot().map(Value::Secure),
        ),
        s if s.starts_with("File\n") || s.starts_with("LinkFile\n") => {
            let (op, path) = s.split_once('\n').ok_or(Issue::Malformed)?;
            if path.contains(['\n', '\r', '\0']) {
                return Err(Issue::UnsafePath);
            }
            match filecheck::inspect(std::path::Path::new(path), &budget) {
                Ok(f) if op == "LinkFile" => {
                    let hash: String = f.sha256.iter().map(|b| format!("{b:02x}")).collect();
                    return Ok(format!(
                        "{}\n{hash}",
                        receipt::encode(&Observation::binary(f))
                    ));
                }
                Ok(f) => Observation::binary(f),
                Err(e) => Observation::absent(Check::File, e),
            }
        }
        s => {
            let mut fields = s.split(' ');
            let job = fields.next().ok_or(Issue::Malformed)?;
            let number = |s: Option<&str>| {
                s.and_then(|x| x.parse::<i64>().ok())
                    .ok_or(Issue::Malformed)
            };
            let window = Window {
                start: number(fields.next())?,
                end: number(fields.next())?,
            };
            let cap = usize::try_from(number(fields.next())?).map_err(|_| Issue::Malformed)?;
            let game = fields
                .next()
                .and_then(Game::lookup)
                .ok_or(Issue::Unsupported)?;
            // The approved window can cross the 7-day bound by the duration of this run.
            let selected = match fields.next() {
                None => None,
                Some(h) if matches!(job, "Sysmon" | "Starts" | "Integrity") => Some(
                    indicators::decode_sha256(h)
                        .filter(|h| *h != [0; 32])
                        .ok_or(Issue::Malformed)?,
                ),
                _ => return Err(Issue::Malformed),
            };
            let at = calendar::now();
            if fields.next().is_some()
                || !(1..=MAX_RECORDS).contains(&cap)
                || !window.validate(at.min(window.start.saturating_add(calendar::MAX_AGE)))
                || window.start < at - calendar::MAX_AGE - MAX_SECONDS as i64
            {
                return Err(Issue::Malformed);
            }
            match job {
                "Sysmon" | "Starts" | "Integrity" => {
                    let source = if job != "Integrity" {
                        Source::Sysmon
                    } else {
                        Source::CodeIntegrity
                    };
                    let b = platform::query(
                        source,
                        window,
                        game.filter(),
                        indicators::hashes(),
                        platform::Compare {
                            selected,
                            second: job == "Starts",
                        },
                        cap,
                        &budget,
                    );
                    Observation::journal_for(&b, window, selected, job == "Starts")
                }
                "Defender" => {
                    let d = platform::gaming_alerts(window, cap, &budget);
                    if d.examined == 0
                        && let Some(i) = d.issue
                    {
                        Observation::absent(Check::Defender, i)
                    } else {
                        Observation {
                            check: Check::Defender,
                            value: Value::Defender {
                                alerts: d.alerts as u32,
                                labels: d.labels,
                                drivers: d.drivers,
                                responses: d.responses as u32,
                                first: d.first,
                            },
                            issue: d.issue,
                            examined: d.examined as u32,
                        }
                    }
                }
                _ => return Err(Issue::Malformed),
            }
        }
    };
    Ok(receipt::encode(&item))
}
#[cfg(not(feature = "ui-harness"))]
fn direct(check: Check, v: Result<Value, Issue>) -> Observation {
    v.map(|value| Observation::direct(check, value))
        .unwrap_or_else(|e| Observation::absent(check, e))
}
#[cfg(feature = "ui-harness")]
pub fn evaluate(message: &str) -> Result<String, Issue> {
    crate::fixtures::simulate(message)
}

#[cfg(any(test, feature = "ui-harness"))]
fn fixture_request() -> Request {
    Request {
        code: "TEST09".into(),
        scope: Scope {
            game: Game::Warzone,
            mode: Mode::Setup,
            window: None,
            sysmon: false,
            integrity: false,
            defender: false,
            file: false,
        },
        file: None,
        permission: true,
        sharing_only_window: true,
    }
}
#[cfg(feature = "ui-harness")]
pub fn simulate_game_launch() {
    let mut guards = 0;
    let budget = Budget::new(Duration::from_secs(10));
    let r = run(
        fixture_request(),
        calendar::now(),
        Instant::now(),
        &budget,
        &isolate::Interrupt::default(),
        |_| {},
        |_| {
            guards += 1;
            if guards > 1 { Err(Stop::Game) } else { Ok(()) }
        },
    );
    assert_eq!(r, Err(Stop::Game));
    assert!(guards >= 2);
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_worker_output_is_transient_and_strict() {
        let hex = "aa".repeat(32);
        let ok = "File OK 0 Embedded 0";
        assert_eq!(
            split_file_reply(&format!("{ok}\n{hex}")),
            Ok((ok, Some(hex.clone())))
        );
        assert_eq!(
            split_file_reply("File Denied 0 -"),
            Ok(("File Denied 0 -", None))
        );
        for s in [
            ok.to_owned(),
            format!("File Denied 0 -\n{hex}"),
            format!("File OK 0 Unsigned 2\n{hex}"),
            format!("{ok}\n{hex}0"),
            format!("{ok}\n{}", "0".repeat(64)),
        ] {
            assert!(split_file_reply(&s).is_err());
        }
    }
    #[test]
    fn no_permission_no_code_or_stale_means_no_launch() {
        let now = calendar::PROFILE_START + 200;
        let mut q = fixture_request();
        assert_eq!(q.validate(now), Ok(()));
        for (permit, private) in [(false, false), (true, false), (false, true)] {
            q.permission = permit;
            q.sharing_only_window = private;
            assert_eq!(q.validate(now), Err(Stop::Declined));
        }
        q = fixture_request();
        assert_eq!(q.validate(calendar::PROFILE_END), Err(Stop::Stale));
        for s in ["", "12345", "1234567", "ABC 23", "ABcd23", "Ü1234"] {
            q.code = s.into();
            assert_eq!(q.validate(now), Err(Stop::Invalid));
        }
    }
    #[test]
    fn extra_file_or_missing_source_cannot_change_selection() {
        let now = calendar::PROFILE_START + 200;
        let mut q = fixture_request();
        q.file = Some(PathBuf::from("PRIVATE-CANARY.dll"));
        assert_eq!(q.validate(now), Err(Stop::Invalid));
        q.scope.file = true;
        assert_eq!(q.validate(now), Err(Stop::Invalid));
        q.scope.mode = Mode::File;
        assert_eq!(q.validate(now), Ok(()));
        q.scope.mode = Mode::Match;
        q.scope.window = Some(Window {
            start: now - 100,
            end: now,
        });
        assert_eq!(q.validate(now), Err(Stop::Invalid));
        q.scope.defender = true;
        assert_eq!(q.validate(now), Ok(()));
        q.file = None;
        assert_eq!(q.validate(now), Err(Stop::Invalid));
    }
    #[test]
    fn simulated_guards_exit_before_the_first_job() {
        for why in [Stop::Game, Stop::Uncertain, Stop::Platform, Stop::Elevated] {
            let budget = Budget::new(Duration::from_secs(2));
            let r = run(
                fixture_request(),
                calendar::PROFILE_START,
                Instant::now(),
                &budget,
                &isolate::Interrupt::default(),
                |_| panic!("Unexpected collector"),
                |_| Err(why),
            );
            assert_eq!(r, Err(why));
        }
    }
}
