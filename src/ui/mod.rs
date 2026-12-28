mod dialogs;
#[cfg(feature = "ui-harness")]
mod harness;
mod native;
mod paint;
mod view;

use matchcheck::{
    calendar,
    checks::*,
    filecheck::report_io,
    model::{Issue, Window},
    receipt,
    run::{self, Request, Running, Update},
};
use std::{path::PathBuf, sync::mpsc::TryRecvError};
use view::*;
use windows_sys::Win32::Foundation::HWND;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Screen {
    Setup,
    Games,
    Running,
    Help,
    Result,
    Pair,
    PairReading,
    PairDetails,
    Details,
    Open,
    Reading,
    Saving,
}
enum Transfer {
    Loaded(Scope, Result<Vec<u8>, Issue>),
    Paired(Result<Vec<u8>, Issue>),
    Saved(Result<(), Issue>),
}

struct Draft {
    // A private, non-exportable use of the same three setup observations.
    self_test: bool,
    code: String,
    mode: Mode,
    game: Game,
    from: String,
    to: String,
    sysmon: bool,
    integrity: bool,
    defender: bool,
    permit: bool,
    share: bool, // share is agreement to window-only sharing
}
impl Draft {
    fn new() -> Self {
        let mut d = Self {
            self_test: true,
            code: String::new(),
            mode: Mode::Setup,
            game: Game::default(),
            from: String::new(),
            to: String::new(),
            sysmon: false,
            integrity: false,
            defender: false,
            permit: false,
            share: false,
        };
        d.recent();
        d
    }
    fn recent(&mut self) {
        let now = calendar::now();
        self.from = calendar::format_utc(now - 1800);
        self.to = calendar::format_utc(now);
    }
    fn scope(&self, has_file: bool) -> Option<Scope> {
        let window = if self.mode.timed() {
            Some(Window {
                start: calendar::parse_utc(self.from.trim())?,
                end: calendar::parse_utc(self.to.trim())?,
            })
        } else {
            None
        };
        Some(Scope {
            game: self.game,
            mode: self.mode,
            window,
            sysmon: self.sysmon && window.is_some(),
            integrity: self.integrity && self.mode == Mode::Match,
            defender: self.defender && window.is_some(),
            file: has_file,
        })
    }
}
struct App {
    transfer: Option<std::sync::mpsc::Receiver<Transfer>>,
    screen: Screen,
    draft: Draft,
    file: Option<PathBuf>,
    notice: String,
    positive: bool,
    private: bool,
    expected_file: bool,
    report: Option<Report>,
    other: Option<Report>,
    imported: bool,
    running: Option<Running>,
    stage: &'static str,
    completed: usize,
    last_tick: u64,
    cancelling: bool,
    opened: Vec<String>, // only session-local report digests. Never written to disk.
}
impl App {
    fn new() -> Self {
        Self {
            screen: Screen::Setup,
            draft: Draft::new(),
            file: None,
            notice: String::new(),
            positive: false,
            private: false,
            expected_file: false,
            report: None,
            other: None,
            imported: false,
            running: None,
            stage: "Preparing",
            completed: 0,
            last_tick: 0,
            cancelling: false,
            opened: Vec::new(),
            transfer: None,
        }
    }
    fn clear_choices(&mut self) {
        self.draft.permit = false;
        self.draft.share = false;
        self.private = false;
    }
    fn reset(&mut self) {
        let history = std::mem::take(&mut self.opened);
        let game = self.draft.game;
        *self = Self::new();
        self.opened = history;
        self.draft.game = game;
    }
    fn fail(&mut self, text: &str) {
        self.notice = text.to_owned();
        self.positive = false;
    }
    fn success(&mut self, text: &str) {
        self.notice = text.to_owned();
        self.positive = true;
    }
    fn snapshot(&mut self, window: HWND) {
        if matches!(self.screen, Screen::Setup | Screen::Open) && !self.draft.self_test {
            self.draft.code = native::text(window, CODE).to_ascii_uppercase();
        }
        if self.screen == Screen::Setup {
            if self.draft.mode.timed() {
                self.draft.from = native::text(window, START);
                self.draft.to = native::text(window, END);
                self.draft.sysmon = native::checked(window, SYSMON);
                self.draft.integrity =
                    self.draft.mode == Mode::Match && native::checked(window, INTEGRITY);
                self.draft.defender = native::checked(window, DEFENDER);
            }
            self.draft.permit = native::checked(window, PERMIT);
            self.draft.share = native::checked(window, SHARE);
        }
        if matches!(self.screen, Screen::Details | Screen::Open | Screen::Pair) {
            self.private = native::checked(window, PRIVATE);
        }
        if self.screen == Screen::Open && self.draft.mode.timed() {
            self.expected_file = native::checked(window, EXPECT_FILE);
        }
    }
    fn start(&mut self) {
        self.report = None;
        self.imported = false;
        if self.draft.self_test {
            if self.draft.mode != Mode::Setup || self.file.is_some() {
                self.reset();
                self.fail("Self-test only checks Windows settings. Please start again.");
                return;
            }
            if !self.draft.permit || !self.draft.share {
                self.fail("Confirm both boxes before starting the self-test.");
                return;
            }
        } else if !valid_code(&self.draft.code) {
            self.fail(
                "Enter 6 letters or digits from the referee. Testing on your own? Choose Self-test.",
            );
            return;
        }
        let Some(scope) = self.draft.scope(self.file.is_some()) else {
            self.fail("Use UTC as YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS.");
            return;
        };
        if scope.mode == Mode::File && !scope.file {
            self.fail("Choose a single local file in private before the check.");
            return;
        }
        if scope.mode.timed() && !scope.sysmon && !scope.integrity && !scope.defender {
            self.fail("Select at least one existing log source. No logging will be enabled.");
            return;
        }
        if !scope.validate(calendar::now()) {
            self.fail("Check UTC times. Use up to four hours in the last seven days, ending no later than now.");
            return;
        }
        let request = Request {
            // The coordinator requires a six-character label on every request.
            // A self-test has no referee code, report preview or export.
            code: if self.draft.self_test {
                "LOCAL0".into()
            } else {
                self.draft.code.clone()
            },
            scope,
            file: self.file.clone(),
            permission: self.draft.permit,
            sharing_only_window: self.draft.share,
        };
        match run::launch(request) {
            Err(e) => self.fail(e.message()),
            Ok(run) => {
                self.running = Some(run);
                self.stage = "Checking permissions and game status";
                self.last_tick = 0;
                self.completed = 0;
                self.file = None;
                self.clear_choices();
                self.screen = Screen::Running;
            }
        }
    }
    fn cancel(&mut self) {
        if let Some(r) = &self.running {
            self.cancelling = true;
            self.stage = "Cancelling and discarding the check";
            r.cancel();
        }
    }
    fn tick(&mut self) -> bool {
        let Some(running) = self.running.as_ref() else {
            return false;
        };
        let tick = running.timer.elapsed().as_secs();
        let mut repaint = self.last_tick != tick;
        self.last_tick = tick;
        loop {
            match running.updates.try_recv() {
                Ok(Update::Progress { .. }) if self.cancelling => continue,
                Ok(Update::Finished(_)) | Err(TryRecvError::Disconnected) if self.cancelling => {
                    self.reset();
                    self.fail(run::Stop::Cancelled.message());
                    return true;
                }
                Ok(Update::Progress { check, completed }) => {
                    self.stage = check.title();
                    self.completed = completed;
                    repaint = true;
                }
                Ok(Update::Finished(Ok(r))) => {
                    self.running = None;
                    self.report = Some(r);
                    self.screen = Screen::Result;
                    return true;
                }
                Ok(Update::Finished(Err(reason))) => {
                    self.reset();
                    self.fail(reason.message());
                    return true;
                }
                Err(TryRecvError::Empty) if tick <= 31 || self.cancelling => return repaint,
                _ => {
                    self.reset();
                    self.fail(run::Stop::Worker.message());
                    return true;
                }
            }
        }
    }

    fn transfer(&mut self, screen: Screen, io: impl FnOnce() -> Transfer + Send + 'static) {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.private = false;
        if std::thread::Builder::new()
            .name("report".into())
            .spawn(move || {
                let _ = tx.send(io());
            })
            .is_err()
        {
            self.fail("Windows could not start a report operation. Try again later.");
            return;
        }
        self.transfer = Some(rx);
        self.screen = screen;
    }
    fn poll(&mut self, window: HWND) -> bool {
        let Some(rx) = &self.transfer else {
            return self.tick();
        };
        let response = rx.try_recv();
        if matches!(response, Err(TryRecvError::Empty)) {
            return false;
        }
        self.transfer = None;
        self.screen = match self.screen {
            Screen::Reading => Screen::Open,
            Screen::PairReading => Screen::Pair,
            _ => Screen::Details,
        };
        match response{
            Ok(Transfer::Paired(Ok(bytes)))=>self.accept_pair(&bytes),
            Ok(Transfer::Paired(Err(_)))=>self.fail("Cannot open this report. Choose an original TXT file from a regular local folder."),
            Ok(Transfer::Loaded(scope,Ok(bytes)))=>self.accept(window,scope,&bytes),
            Ok(Transfer::Loaded(_,Err(_)))=>self.fail("Cannot open this report. Use a small TXT file in a regular local folder."),
            Ok(Transfer::Saved(Ok(())))=>self.success("Report saved locally. No copy was sent."),
            Ok(Transfer::Saved(Err(Issue::Denied)))=>self.fail("Choose a different private folder or retry later. Existing files cannot be replaced."),
            Ok(Transfer::Saved(Err(_)))=>self.fail("Cannot confirm the save. Check the chosen folder before retrying."),
            Err(_)=>self.fail("Report operation interrupted. Check the selected location before retrying."),
        }
        true
    }
    fn import(&mut self, window: HWND) {
        self.report = None;
        self.imported = false;
        if !self.private {
            self.fail("Stop sharing and confirm before opening a file.");
            return;
        }
        if !valid_code(&self.draft.code) {
            self.fail("Enter the six-character code used for the original check.");
            return;
        }
        let Some(scope) = self
            .draft
            .scope(self.draft.mode == Mode::File || self.expected_file)
        else {
            self.fail("Go back and set the original UTC time window.");
            return;
        };
        if scope.mode.timed() && !scope.sysmon && !scope.integrity && !scope.defender {
            self.fail("Go back and select the same log sources as the original check.");
            return;
        }
        self.private = false;
        let Some(path) = dialogs::choose(window, dialogs::Kind::Report) else {
            return;
        };
        self.transfer(Screen::Reading, move || {
            Transfer::Loaded(scope, report_io::load(&path))
        });
    }
    fn accept(&mut self, window: HWND, scope: Scope, bytes: &[u8]) {
        match receipt::read(
            bytes,
            &self.draft.code,
            self.draft.mode,
            self.draft.game,
            calendar::now(),
        ) {
            Ok(r) => {
                // A reviewer does not need a copy of the player's private
                // binary. Confirm inclusion separately, never request it here.
                if r.scope != scope {
                    self.fail("Different time, sources or file option. Confirm the original scope before reopening.");
                    return;
                }
                let Some(hash) = receipt::digest(bytes) else {
                    self.fail("Cannot check the report checksum.");
                    return;
                };
                let duplicate = self.opened.contains(&hash);
                if !dialogs::confirm_import(window, &r, duplicate) {
                    return;
                }
                if !duplicate {
                    if self.opened.len() >= 32 {
                        self.opened.remove(0);
                    }
                    self.opened.push(hash);
                }
                self.report = Some(r);
                self.imported = true;
                self.file = None;
                self.clear_choices();
                self.screen = Screen::Result;
            }
            Err(reason) => self.fail(match reason {
                receipt::Reject::Damaged => {
                    "Report format, facts or checksum did not match. No result."
                }
                receipt::Reject::WrongCode => "The referee code is different. No result.",
                receipt::Reject::WrongScope => {
                    "The report uses a different game or check scope. No result."
                }
                receipt::Reject::Expired => {
                    "Report or profile is stale, or the local clock disagrees. No result."
                }
            }),
        }
    }
    fn choose_pair(&mut self, window: HWND) {
        if !self.private {
            self.fail("Stop sharing and confirm permission from both computer owners first.");
            return;
        }
        self.private = false;
        let Some(path) = dialogs::choose(window, dialogs::Kind::Report) else {
            return;
        };
        self.other = None;
        self.transfer(Screen::PairReading, move || {
            Transfer::Paired(report_io::load(&path))
        });
    }
    fn accept_pair(&mut self, bytes: &[u8]) {
        self.other = None;
        let Some(game) = self.report.as_ref() else {
            self.reset();
            return;
        };
        match receipt::pair(game, bytes, calendar::now()) {
            Ok(r) => {
                self.other = Some(r);
                self.notice.clear();
            }
            Err(reason) => self.fail(reason.reason()),
        }
    }
    fn save(&mut self, window: HWND) {
        if self.imported || self.draft.self_test {
            return;
        }
        if !self.private {
            self.fail("Stop sharing before saving. Confirm with the checkbox above.");
            return;
        }
        let Some(doc) = self.report.as_ref().and_then(receipt::render) else {
            self.fail("Cannot validate report.");
            return;
        };
        self.private = false;
        let Some(path) = dialogs::choose(window, dialogs::Kind::Save) else {
            return;
        };
        self.transfer(Screen::Saving, move || {
            Transfer::Saved(report_io::save(&path, doc.as_bytes()))
        });
    }
    fn action(&mut self, window: HWND, id: u16) -> bool {
        match id {
            PERMIT | SHARE | PRIVATE | EXPECT_FILE => return false,
            SYSMON | INTEGRITY | DEFENDER if self.screen == Screen::Setup => {
                // Changing the scope must invalidate earlier authorization.
                native::uncheck(window, PERMIT);
                self.draft.permit = false;
                return false;
            }
            _ => {}
        }
        self.snapshot(window);
        self.notice.clear();
        self.positive = false;
        if matches!(id, CHOOSE | VERIFY | SAVE | PAIR_LOAD)
            && let Err(reason) = run::local_session()
        {
            self.clear_choices();
            self.file = None;
            self.fail(reason.message());
            return true;
        }
        match (self.screen, id) {
            (Screen::Setup, GAMES) => {
                self.clear_choices();
                self.screen = Screen::Games;
            }
            (Screen::Games, GAME_WZ | GAME_CS | GAME_OW) => {
                let game = match id {
                    GAME_WZ => Game::Warzone,
                    GAME_CS => Game::CounterStrike,
                    _ => Game::Overwatch,
                };
                if game != self.draft.game || self.draft.self_test {
                    self.reset();
                    self.draft.game = game;
                    self.draft.self_test = false;
                }
                self.screen = Screen::Setup;
            }
            (Screen::Setup, SELF_TEST | MODE_SETUP | MODE_MATCH | MODE_FILE | MODE_SECOND) => {
                let mode = match id {
                    SELF_TEST | MODE_SETUP => Mode::Setup,
                    MODE_MATCH => Mode::Match,
                    MODE_SECOND => Mode::Second,
                    _ => Mode::File,
                };
                if mode != self.draft.mode || self.draft.self_test != (id == SELF_TEST) {
                    self.file = None;
                    self.clear_choices();
                    self.draft.mode = mode;
                    self.draft.self_test = id == SELF_TEST;
                    if self.draft.self_test {
                        self.draft.code.clear();
                    }
                    self.draft.sysmon = false;
                    self.draft.integrity = false;
                    self.draft.defender = false;
                    self.expected_file = false;
                }
            }
            (Screen::Setup, LAST) => {
                self.clear_choices();
                self.draft.recent();
            }
            (Screen::Setup, CHOOSE) => {
                self.file = None;
                self.clear_choices();
                if dialogs::confirm_private(window)
                    && let Some(path) = dialogs::choose(window, dialogs::Kind::Binary)
                {
                    self.file = Some(path);
                }
            }
            (Screen::Setup, CLEAR) => {
                self.file = None;
                self.clear_choices();
            }
            (Screen::Setup, RUN) => self.start(),
            (Screen::Setup, OPEN) => {
                self.clear_choices();
                self.draft.self_test = false;
                self.expected_file = self.file.is_some();
                self.file = None;
                self.screen = Screen::Open;
            }
            (Screen::Setup, HELP) => self.screen = Screen::Help,
            (Screen::Running, STOP) => self.cancel(),
            (Screen::Reading, STOP) => {
                self.transfer = None;
                self.screen = Screen::Open;
                self.fail("Report opening cancelled.");
            }
            (Screen::Open, VERIFY) => self.import(window),
            (Screen::Open | Screen::Help | Screen::Games, BACK_SETUP) => {
                self.clear_choices();
                self.screen = Screen::Setup;
            }
            (Screen::Result, NEW) => self.reset(),
            (Screen::Result, PAIR)
                if self
                    .report
                    .as_ref()
                    .is_some_and(|r| r.scope.mode == Mode::Match) =>
            {
                self.private = false;
                self.other = None;
                self.screen = Screen::Pair;
            }
            (Screen::Pair, PAIR_LOAD) if self.other.is_none() => self.choose_pair(window),
            (Screen::PairReading, STOP) => {
                self.transfer = None;
                self.screen = Screen::Pair;
                self.fail("Report opening cancelled.");
            }
            (Screen::Pair, REVIEW) if self.other.is_some() => self.screen = Screen::PairDetails,
            (Screen::PairDetails, BACK) => self.screen = Screen::Pair,
            (Screen::Pair, BACK) => {
                self.private = false;
                self.other = None;
                self.screen = Screen::Result;
            }
            (Screen::Result, REVIEW) if !self.draft.self_test => {
                self.private = false;
                self.screen = Screen::Details;
            }
            (Screen::Details, BACK) => {
                self.private = false;
                self.screen = Screen::Result;
            }
            (Screen::Details, SAVE) => self.save(window),
            _ => return false,
        }
        true
    }
}

pub fn open() -> i32 {
    #[cfg(feature = "ui-harness")]
    if std::env::var_os("MATCHCHECK_QA").as_deref() == Some(std::ffi::OsStr::new("1")) {
        return harness::exercise();
    }
    native::open()
}
