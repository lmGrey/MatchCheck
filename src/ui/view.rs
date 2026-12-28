//! Declarative layout in Windows device-independent pixels. Every label, edit,
//! switch and button also exists as a real Win32 child for keyboard and AT.
use super::{App, Screen};
use matchcheck::{calendar::format_utc, checks::*};

pub const WIDTH: i32 = 880;
pub const HEIGHT: i32 = 626;
pub const CODE: u16 = 101;
pub const START: u16 = 102;
pub const END: u16 = 103;
pub const PERMIT: u16 = 104;
pub const SHARE: u16 = 105;
pub const SYSMON: u16 = 106;
pub const INTEGRITY: u16 = 107;
pub const DEFENDER: u16 = 108;
pub const PRIVATE: u16 = 109;
pub const DETAILS: u16 = 110;
pub const EXPECT_FILE: u16 = 111;
pub const MODE_SETUP: u16 = 210;
pub const MODE_MATCH: u16 = 211;
pub const MODE_FILE: u16 = 212;
pub const RUN: u16 = 213;
pub const STOP: u16 = 214;
pub const NEW: u16 = 215;
pub const REVIEW: u16 = 216;
pub const HELP: u16 = 217;
pub const BACK: u16 = 218;
pub const SAVE: u16 = 219;
pub const OPEN: u16 = 220;
pub const CHOOSE: u16 = 221;
pub const LAST: u16 = 222;
pub const CLEAR: u16 = 223;
pub const VERIFY: u16 = 224;
pub const BACK_SETUP: u16 = 225;
pub const GAMES: u16 = 226;
pub const GAME_WZ: u16 = 227;
pub const GAME_CS: u16 = 228;
pub const GAME_OW: u16 = 229;
pub const MODE_SECOND: u16 = 230;
pub const PAIR: u16 = 231;
pub const PAIR_LOAD: u16 = 232;
pub const SELF_TEST: u16 = 233;
pub const DEMO: bool = cfg!(feature = "ui-harness");
pub type Rect = [i32; 4];
pub type Color = u32;
pub const WHITE: Color = 0xFFFFFF;
pub const BG: Color = 0xF3F6F5;
pub const INK: Color = 0x162B28;
pub const MUTED: Color = 0x4A605B;
pub const DARK: Color = 0x142E2B;
pub const MINT: Color = 0xB6E8D8;
pub const TEAL: Color = 0x086455;
pub const PALE: Color = 0xE1F1EC;
pub const BORDER: Color = 0xCFDAD7;
const ERROR: Color = 0x9C3833;
const WARN: Color = 0x805600;
const YELLOW: Color = 0xFFF1C8;
const GREEN: Color = 0xD9F3E6;
const RED: Color = 0xFFE6E4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Font {
    Small,
    Body,
    Strong,
    Kicker,
    Title,
    Banner,
    Code,
    Mono,
}
impl Font {
    pub const ALL: [Font; 8] = [
        Self::Small,
        Self::Body,
        Self::Strong,
        Self::Kicker,
        Self::Title,
        Self::Banner,
        Self::Code,
        Self::Mono,
    ];
    pub fn style(self) -> (i32, i32, bool) {
        match self {
            Self::Small => (14, 400, false),
            Self::Body => (16, 400, false),
            Self::Strong => (16, 600, false),
            Self::Kicker => (13, 600, false),
            Self::Title => (26, 600, false),
            Self::Banner => (24, 600, false),
            Self::Code => (23, 600, true),
            Self::Mono => (15, 400, true),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Label,
    Button,
    Check(bool),
    Edit(usize),
    Text,
}
pub struct Control {
    pub id: u16,
    pub kind: Kind,
    pub rect: Rect,
    pub text: String,
    pub font: Font,
    pub fg: Color,
    pub bg: Color,
}
pub struct Panel(pub Rect, pub Color, pub i32);
pub struct Page {
    pub panels: Vec<Panel>,
    pub controls: Vec<Control>,
    pub initial: u16,
    pub default: u16,
}
impl Page {
    fn base(game: Game, self_test: bool) -> Self {
        let mut page = Self {
            panels: vec![],
            controls: vec![],
            initial: CODE,
            default: RUN,
        };
        page.panel([0, 0, WIDTH, 62], DARK, 0);
        page.panel([26, 16, 31, 30], MINT, 8);
        page.text([33, 16, 20, 29], "✓", Font::Code, DARK, MINT);
        page.text([68, 13, 169, 38], "MatchCheck", Font::Title, WHITE, DARK);
        page.text(
            [247, 23, 299, 24],
            if self_test {
                "WINDOWS    /    PRIVATE".into()
            } else {
                format!("{}    /    {}", game.name().to_uppercase(), game.profile())
            },
            Font::Kicker,
            MINT,
            DARK,
        );
        let tag = if DEMO {
            "DEMO   /   NO PC CHECK"
        } else {
            "INTERNAL TEST ONLY"
        };
        page.text([551, 23, 193, 24], tag, Font::Kicker, 0xFFE2A2, DARK);
        page.text(
            [757, 22, 108, 24],
            format!("v{VERSION}"),
            Font::Mono,
            WHITE,
            DARK,
        );
        page
    }
    fn panel(&mut self, rect: Rect, color: Color, r: i32) {
        self.panels.push(Panel(rect, color, r));
    }
    fn text(&mut self, rect: Rect, s: impl Into<String>, font: Font, fg: Color, bg: Color) {
        self.controls.push(Control {
            id: 1000 + self.controls.len() as u16,
            rect,
            text: s.into(),
            kind: Kind::Label,
            font,
            fg,
            bg,
        });
    }
    fn button(&mut self, id: u16, rect: Rect, label: &str, primary: bool) {
        self.controls.push(Control {
            id,
            kind: Kind::Button,
            rect,
            text: label.to_owned(),
            font: Font::Strong,
            fg: if primary { WHITE } else { INK },
            bg: if primary { TEAL } else { WHITE },
        });
    }
    fn check(&mut self, id: u16, rect: Rect, label: &str, selected: bool, bg: Color) {
        self.controls.push(Control {
            id,
            rect,
            kind: Kind::Check(selected),
            text: label.to_owned(),
            font: Font::Body,
            fg: INK,
            bg,
        });
    }
    fn edit(&mut self, id: u16, rect: Rect, value: &str, len: usize) {
        self.controls.push(Control {
            id,
            rect,
            text: value.to_owned(),
            kind: Kind::Edit(len),
            font: if id == CODE { Font::Code } else { Font::Mono },
            fg: INK,
            bg: WHITE,
        });
    }
    fn heading(&mut self, s: &str) {
        self.text([27, 78, 820, 39], s, Font::Title, INK, BG);
    }
    fn warning(&mut self, app: &App, y: i32, w: i32) {
        if !app.notice.is_empty() {
            self.text(
                [28, y, w, 53],
                app.notice.clone(),
                Font::Small,
                if app.positive { TEAL } else { ERROR },
                BG,
            );
        }
    }
    fn setup(&mut self, app: &App) {
        let d = &app.draft;
        self.initial = if d.self_test { PERMIT } else { CODE };
        self.text(
            [27, 76, 336, 38],
            if d.self_test {
                "Private self-test"
            } else {
                "Prepare a check"
            },
            Font::Title,
            INK,
            BG,
        );
        if d.self_test {
            self.button(HELP, [530, 77, 134, 36], "How it works", false);
            self.button(MODE_SETUP, [674, 77, 178, 36], "Referee checks", false);
            self.panel([28, 129, 824, 62], PALE, 10);
            self.text(
                [48, 147, 341, 29],
                "No game or referee code needed",
                Font::Strong,
                TEAL,
                PALE,
            );
            self.text(
                [393, 147, 441, 29],
                "Your result stays in this window.",
                Font::Body,
                INK,
                PALE,
            );
        } else {
            self.button(GAMES, [383, 77, 155, 36], "Change game", false);
            self.button(HELP, [548, 77, 130, 36], "How it works", false);
            self.button(OPEN, [688, 77, 164, 36], "Open report", false);
            self.text([29, 126, 113, 21], "ON YOUR OWN", Font::Kicker, MUTED, BG);
            self.button(SELF_TEST, [28, 149, 113, 42], "Self-test", d.self_test);
            self.text(
                [159, 126, 450, 21],
                "WITH A REFEREE",
                Font::Kicker,
                MUTED,
                BG,
            );
            for (id, m, x, width) in [
                (MODE_SETUP, Mode::Setup, 158, 108),
                (MODE_MATCH, Mode::Match, 274, 128),
                (MODE_SECOND, Mode::Second, 410, 114),
                (MODE_FILE, Mode::File, 532, 100),
            ] {
                self.button(id, [x, 149, width, 42], m.title(), m == d.mode);
            }
            self.text([649, 126, 204, 21], "REFEREE CODE", Font::Kicker, MUTED, BG);
            self.edit(CODE, [648, 149, 204, 42], &d.code, 7);
        }
        self.panel([28, 206, 824, 229], WHITE, 12);
        match d.mode {
            Mode::Setup => {
                self.text(
                    [48, 221, 775, 26],
                    if d.self_test {
                        "Check three Windows settings".into()
                    } else {
                        format!("Windows setup for {}", d.game.name())
                    },
                    Font::Strong,
                    INK,
                    WHITE,
                );
                self.text([48,248,775,26],if d.self_test { "See your boot settings without opening your files or event logs. This check cannot detect cheating." } else { "Local settings only. Event requirements may differ. No event history or game files are opened." },Font::Body,MUTED,WHITE);
                for (i, (name, desc)) in [
                    (
                        "Boot mode",
                        "Whether Windows started through UEFI or legacy BIOS.",
                    ),
                    (
                        "TPM version",
                        "The version of the security chip Windows reports.",
                    ),
                    (
                        "Secure Boot",
                        "Whether Windows reports Secure Boot turned on.",
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let y = 282 + i as i32 * 47;
                    self.panel([48, y, 782, 1], BORDER, 0);
                    self.text(
                        [49, y + 12, 34, 24],
                        format!("0{}", i + 1),
                        Font::Mono,
                        TEAL,
                        WHITE,
                    );
                    self.text([96, y + 11, 154, 24], name, Font::Strong, INK, WHITE);
                    self.text([251, y + 11, 572, 30], desc, Font::Body, MUTED, WHITE);
                }
            }
            Mode::Match | Mode::Second => {
                let second = d.mode == Mode::Second;
                self.text(
                    [47, 216, 270, 21],
                    "START UTC  /  YYYY-MM-DD HH:MM:SS",
                    Font::Kicker,
                    MUTED,
                    WHITE,
                );
                self.edit(START, [47, 239, 261, 33], &d.from, 24);
                self.text(
                    [328, 216, 281, 21],
                    "END UTC  /  END TIME EXCLUDED",
                    Font::Kicker,
                    MUTED,
                    WHITE,
                );
                self.edit(END, [328, 239, 265, 33], &d.to, 24);
                self.button(LAST, [611, 236, 217, 38], "Last 30 minutes", false);
                self.text([48,280,775,23],if second{"On the second PC, use the same code, game and exact UTC times. Start both checks within 15 minutes."}else{"Includes setup. Select existing Windows logs below. Up to 4 hours within the last 7 days."},Font::Small,MUTED,WHITE);
                self.check(
                    SYSMON,
                    [48, 307, 253, 25],
                    if second {
                        "Sysmon starts only"
                    } else {
                        "Sysmon activity"
                    },
                    d.sysmon,
                    WHITE,
                );
                if !second {
                    self.check(
                        INTEGRITY,
                        [309, 307, 234, 25],
                        "Code Integrity",
                        d.integrity,
                        WHITE,
                    );
                }
                self.check(
                    DEFENDER,
                    [if second { 309 } else { 554 }, 307, 275, 25],
                    "Defender · 14 names + driver rule",
                    d.defender,
                    WHITE,
                );
                self.text([48,335,783,44],if second{"Local only. Sysmon compares start hashes with a historical malware list and any chosen file. Defender checks game alerts and vulnerable driver writes. No setup or remote checks."}else{"Sysmon checks game activity and malware hashes. Compare a chosen file with starts, modules, drivers and Code Integrity decisions. Defender checks game alerts and vulnerable driver writes."},Font::Small,MUTED,WHITE);
                self.file_row(app, 382);
            }
            Mode::File => {
                self.text(
                    [48, 222, 752, 25],
                    "Check one local binary",
                    Font::Strong,
                    INK,
                    WHITE,
                );
                self.text([48,254,775,53],"Choose a local EXE, DLL or SYS file up to 256 MiB. The file is read once for SHA-256 and may be read again to verify its Windows signature. It is never run or uploaded.",Font::Body,MUTED,WHITE);
                self.text([48,312,772,54],format!("Compares with {} historical malware fingerprints from Activision Research. No official game-build baseline is included. A match does not establish use in play.",matchcheck::indicators::COUNT),Font::Body,MUTED,WHITE);
                self.file_row(app, 380);
            }
        }
        self.text([29,446,818,23],"Up to 30 seconds. Checks for an open game by name. No uploads, remote access or automatic reports.",Font::Small,MUTED,BG);
        self.check(
            PERMIT,
            [29, 475, 818, 27],
            if d.self_test {
                "I agree to check these settings. Games are closed and no review is on hold."
            } else {
                "I allow these checks. Supported games are closed and no official hold is in effect."
            },
            d.permit,
            BG,
        );
        self.check(
            SHARE,
            [29, 509, 818, 27],
            if d.self_test {
                "I understand this is a private test. If I share my screen, I’ll show only this window."
            } else {
                "I understand the scope and will share only this app window, if sharing."
            },
            d.share,
            BG,
        );
        if app.notice.is_empty() {
            let instructions = if d.self_test {
                "For a match, a file or a second PC, choose Referee checks."
            } else {
                "The referee gives you 6 letters or digits to link this check to the call. Never enter a password or sign-in code."
            };
            self.text([29, 559, 575, 52], instructions, Font::Small, MUTED, BG);
        } else {
            self.warning(app, 554, 578);
        }
        self.button(
            RUN,
            [632, 555, 220, 49],
            if d.self_test {
                "Run self-test"
            } else {
                "Run check"
            },
            true,
        );
    }
    fn file_row(&mut self, app: &App, y: i32) {
        self.button(
            CHOOSE,
            [47, y, 190, 37],
            if app.file.is_some() {
                "Change file"
            } else {
                "Choose file"
            },
            false,
        );
        if app.file.is_some() {
            self.text(
                [258, y + 8, 392, 22],
                "One file selected privately. Name hidden.",
                Font::Small,
                TEAL,
                WHITE,
            );
            self.button(CLEAR, [690, y, 137, 36], "Remove", false);
        } else {
            let hint = if app.draft.mode.timed() {
                "Optional. Choose privately before sharing. EXE, DLL or SYS, up to 256 MiB."
            } else {
                "Stop sharing before opening the file picker."
            };
            self.text([253, y + 6, 575, 40], hint, Font::Small, MUTED, WHITE);
        }
    }
    fn checking(&mut self, app: &App) {
        self.initial = STOP;
        self.default = 0;
        self.heading(if app.draft.self_test {
            "Checking Windows settings"
        } else {
            "Checking the selected scope"
        });
        let Some(run) = app.running.as_ref() else {
            return;
        };
        self.text(
            [29, 120, 818, 25],
            if app.draft.self_test {
                format!(
                    "Private self-test    /    Started {} UTC",
                    format_utc(run.started)
                )
            } else {
                format!(
                    "{}    /    {}    /    Code {}    /    Started {} UTC",
                    app.draft.mode.title(),
                    app.draft.game.profile(),
                    app.draft.code,
                    format_utc(run.started)
                )
            },
            Font::Body,
            MUTED,
            BG,
        );
        self.panel([28, 169, 824, 214], WHITE, 12);
        self.text(
            [54, 195, 760, 25],
            "LOCAL CHECK IN PROGRESS",
            Font::Kicker,
            TEAL,
            WHITE,
        );
        self.text([54, 227, 760, 42], app.stage, Font::Title, INK, WHITE);
        self.panel([54, 283, 766, 8], BORDER, 7);
        self.panel(
            [
                54,
                283,
                (766 * app.completed as i32 / run.total as i32).max(14),
                8,
            ],
            TEAL,
            7,
        );
        self.text(
            [54, 310, 760, 26],
            format!(
                "{} of {} checks returned    /    {}s elapsed    /    30s maximum",
                app.completed,
                run.total,
                run.timer.elapsed().as_secs()
            ),
            Font::Body,
            MUTED,
            WHITE,
        );
        self.text([29,411,806,71],"Keep the game closed during the check. Cancel at any time to discard observations. A cancelled run has no result and cannot produce a report.",Font::Body,MUTED,BG);
        self.button(STOP, [632, 555, 220, 49], "Cancel check", false);
    }
    fn result(&mut self, app: &App, r: &Report) {
        let self_test = app.draft.self_test;
        self.initial = if self_test { NEW } else { REVIEW };
        self.default = self.initial;
        let outcome = r.outcome();
        let (fg, bg, icon) = match outcome {
            Outcome::Green => (TEAL, GREEN, "✓"),
            Outcome::Red => (ERROR, RED, "×"),
            Outcome::Incomplete => (WARN, YELLOW, "?"),
            Outcome::Review => (WARN, YELLOW, "!"),
        };
        let prefix = if app.imported {
            "OPENED REPORT  /  UNVERIFIED"
        } else {
            "LOCAL CHECK"
        };
        if self_test {
            self.text(
                [29, 76, 819, 25],
                "SELF-TEST    /    WINDOWS SETTINGS",
                Font::Strong,
                INK,
                BG,
            );
        } else {
            self.text(
                [29, 76, 609, 25],
                format!(
                    "{prefix}    /    {}    /    {}",
                    r.scope.mode.title().to_uppercase(),
                    r.scope.game.profile()
                ),
                Font::Strong,
                INK,
                BG,
            );
            self.text(
                [657, 74, 198, 33],
                format!("CODE {}", r.code),
                Font::Code,
                INK,
                BG,
            );
        }
        self.panel([28, 113, 824, 101], bg, 10);
        self.panel([28, 113, 6, 101], fg, 3);
        let headline = match (self_test, outcome) {
            (true, Outcome::Green) => "Three settings confirmed",
            (true, Outcome::Review) => "Check your settings",
            _ => outcome.headline(),
        };
        self.text(
            [50, 123, 771, 35],
            format!("{icon}  {}   /   {headline}", outcome.label()),
            Font::Banner,
            fg,
            bg,
        );
        let next = match (self_test, r.clock_shift, outcome) {
            (true, false, Outcome::Green) => {
                "Windows reports UEFI, TPM 2.0 and Secure Boot enabled. No further action is needed for this test."
            }
            (true, false, Outcome::Review) => {
                "Review the Windows settings below. A different configuration does not indicate cheating."
            }
            (true, false, Outcome::Incomplete) => {
                "Windows could not confirm every setting. Leave security protections on."
            }
            _ => r.next(),
        };
        self.text([51, 161, 776, 46], next, Font::Body, INK, bg);
        self.text(
            [29, 223, 822, 25],
            if self_test {
                format!(
                    "{} of {} settings checked    /    {} UTC",
                    r.complete(),
                    r.items.len(),
                    format_utc(r.finish)
                )
            } else {
                format!(
                    "Checks completed  {} of {}    /    {} - {} UTC",
                    r.complete(),
                    r.items.len(),
                    format_utc(r.start),
                    format_utc(r.finish)
                )
            },
            Font::Strong,
            INK,
            BG,
        );
        if let Some(w) = r.scope.window {
            self.text(
                [29, 248, 821, 23],
                format!(
                    "Match window    {} to {} UTC    /    end excluded",
                    format_utc(w.start),
                    format_utc(w.end)
                ),
                Font::Small,
                MUTED,
                BG,
            );
        }
        let y0 = if r.scope.window.is_some() { 277 } else { 257 };
        let dy = if r.items.len() >= 6 { 30 } else { 42 };
        self.panel([28, y0, 824, dy * r.items.len() as i32 + 10], WHITE, 9);
        for (i, o) in r.items.iter().enumerate() {
            let y = y0 + 5 + i as i32 * dy;
            if i > 0 {
                self.panel([47, y, 786, 1], 0xE4EBE8, 0);
            }
            let (label, c) = match o.outcome() {
                Outcome::Green if o.check.is_log() => ("Queried", MUTED),
                Outcome::Green => ("Checked", TEAL),
                Outcome::Incomplete => ("Incomplete", WARN),
                Outcome::Review if o.missing() => ("Partial review", WARN),
                Outcome::Review => ("Review", WARN),
                Outcome::Red if outcome == Outcome::Red => ("Security hit", ERROR),
                Outcome::Red => ("Review", WARN),
            };
            let cy = y + (dy - 22) / 2;
            self.text([48, cy, 180, 24], o.check.title(), Font::Strong, INK, WHITE);
            self.text([230, cy, 486, 23], o.short(), Font::Body, INK, WHITE);
            self.text([723, cy + 1, 110, 21], label, Font::Small, c, WHITE);
        }
        match r.scope.mode {
            Mode::Setup => {
                self.text(
                    [29, 409, 819, 22],
                    "WHAT THIS COVERS",
                    Font::Kicker,
                    MUTED,
                    BG,
                );
                let hint = if self_test {
                    "These are local Windows readings. This test cannot detect cheating or tell you whether a game will run."
                } else if r.scope.game == Game::Warzone {
                    "Use Activision's Secure Attestation Wizard for publisher readiness. Only Windows settings were checked here."
                } else {
                    "Confirm the organizer's published requirements. These Windows settings do not determine match eligibility."
                };
                self.text([29, 435, 819, 56], hint, Font::Body, INK, BG);
            }
            Mode::File => {
                self.text(
                    [29, 333, 820, 23],
                    "FILE SAFETY REFERENCE",
                    Font::Kicker,
                    MUTED,
                    BG,
                );
                self.text([29,362,819,60],format!("Activision Research published these {} historical malware fingerprints in 2021. The list covers a small set of files distributed as cheats.",matchcheck::indicators::COUNT),Font::Body,INK,BG);
                let guidance = if outcome == Outcome::Red {
                    "Leave the file closed. Contact a trusted security professional. Do not send the file to a referee."
                } else {
                    "A signature can help establish the source of a file. It cannot tell you whether the file was allowed in a match."
                };
                self.text([29, 431, 819, 60], guidance, Font::Body, INK, BG);
            }
            Mode::Match => {}
            Mode::Second => {
                self.text([29,425,816,64],"Show this report ID to the referee. To compare reports, open the match result on the game PC or referee PC and choose Compare PCs. Only share a saved report with permission.",Font::Body,INK,BG);
            }
        }
        if self_test {
            self.text(
                [29, 556, 551, 48],
                "No report saved or shared. Start over or close the app to clear your result.",
                Font::Small,
                MUTED,
                BG,
            );
            self.button(NEW, [632, 555, 220, 49], "Start over", true);
            return;
        }
        self.text(
            [29, 502, 820, 43],
            r.scope.excluded(),
            Font::Small,
            MUTED,
            BG,
        );
        self.button(NEW, [28, 555, 185, 48], "New check", false);
        let tag = matchcheck::receipt::report_id(r).unwrap_or_else(|| "Unavailable".into());
        self.text(
            [229, 554, 296, 23],
            format!("Report ID  {tag}"),
            Font::Mono,
            INK,
            BG,
        );
        self.text(
            [229, 579, 296, 40],
            if app.imported {
                "Compare with the ID seen on the live call."
            } else {
                "No auto-save. No proof of fair play."
            },
            Font::Small,
            MUTED,
            BG,
        );
        if r.scope.mode == Mode::Match {
            self.button(PAIR, [532, 555, 154, 48], "Compare PCs", false);
            self.button(REVIEW, [696, 555, 156, 48], "View details", true);
        } else {
            self.button(REVIEW, [603, 555, 249, 48], "View details", true);
        }
    }
    fn pair(&mut self, app: &App, game: &Report) {
        self.default = BACK;
        self.initial = BACK;
        self.heading("Compare two local reports");
        let Some(w) = game.scope.window else {
            return;
        };
        self.text(
            [29, 118, 822, 26],
            format!(
                "{}    /    Code {}    /    {} to {} UTC",
                game.scope.game.name(),
                game.code,
                format_utc(w.start),
                format_utc(w.end)
            ),
            Font::Body,
            INK,
            BG,
        );
        self.button(BACK, [28, 555, 172, 48], "Back to result", false);
        if let Some(second) = &app.other {
            for (i, (name, r)) in [("GAME PC", game), ("SECOND PC", second)]
                .into_iter()
                .enumerate()
            {
                let x = 28 + i as i32 * 416;
                self.panel([x, 162, 408, 272], WHITE, 10);
                self.text(
                    [x + 20, 179, 368, 24],
                    format!(
                        "{name}    /    {}",
                        matchcheck::receipt::report_id(r).unwrap_or_default()
                    ),
                    Font::Mono,
                    TEAL,
                    WHITE,
                );
                let status = r.outcome();
                let (color, bg) = if status == Outcome::Red {
                    (ERROR, RED)
                } else {
                    (WARN, YELLOW)
                };
                self.panel([x + 19, 210, 369, 40], bg, 7);
                self.text(
                    [x + 31, 218, 345, 26],
                    format!("{}    {}", status.label(), status.headline()),
                    Font::Strong,
                    color,
                    bg,
                );
                self.text(
                    [x + 20, 264, 367, 22],
                    format!(
                        "Run at {} UTC   /   {} of {} done",
                        matchcheck::calendar::clock(r.start),
                        r.complete(),
                        r.items.len()
                    ),
                    Font::Small,
                    MUTED,
                    WHITE,
                );
                for (n, item) in r
                    .items
                    .iter()
                    .filter(|o| o.check.is_log() || o.check == Check::File)
                    .enumerate()
                {
                    let state = match item.outcome() {
                        Outcome::Red => "Security hit",
                        Outcome::Incomplete => "Incomplete",
                        Outcome::Review if item.missing() => "Partial review",
                        Outcome::Review => "Review",
                        Outcome::Green if item.check.is_log() => "Queried",
                        Outcome::Green => "Checked",
                    };
                    let y = 296 + n as i32 * 30;
                    self.text(
                        [x + 20, y, 194, 23],
                        item.check.title(),
                        Font::Body,
                        INK,
                        WHITE,
                    );
                    self.text([x + 223, y, 160, 23], state, Font::Strong, INK, WHITE);
                }
            }
            self.text([29,448,822,47],"The code, game and window agree. Verify both live IDs. Only selected logs and files are listed. Neither report verifies a connection between PCs or an external aid.",Font::Body,INK,BG);
            self.text(
                [29, 504, 821, 44],
                format!(
                    "Run starts differ by {} seconds. {}",
                    game.start.abs_diff(second.start),
                    game.shared_references(second)
                ),
                Font::Small,
                MUTED,
                BG,
            );
            self.button(REVIEW, [571, 555, 281, 48], "Second PC details", true);
        } else {
            self.panel([28, 163, 824, 227], WHITE, 11);
            for (i,(title,detail)) in [
                ("01    Use a separate, voluntary check","Ask the owner to run Second PC locally with the same code, game and exact UTC window. Start both checks within 15 minutes. Never request remote access."),
                ("02    Compare the original reports","Use a local TXT report saved with the owner's permission. Check each report ID against the live call. A report cannot prove that a second PC was used for play.")
            ].into_iter().enumerate(){
                let y=181+i as i32*101;
                self.text([48,y,780,27],title,Font::Strong,TEAL,WHITE);
                self.text([48,y+30,780,60],detail,Font::Body,INK,WHITE);
            }
            self.check(
                PRIVATE,
                [29, 408, 819, 30],
                "Sharing is off. Both owners agree to compare these reports locally.",
                app.private,
                BG,
            );
            self.text([29,450,819,40],"No network access, automatic collection or combined verdict. Missing evidence carries no suspicion.",Font::Small,MUTED,BG);
            self.warning(app, 493, 818);
            self.button(
                PAIR_LOAD,
                [551, 555, 301, 48],
                "Open second PC report",
                true,
            );
        }
    }
    fn details(&mut self, app: &App, r: &Report) {
        self.initial = BACK;
        self.default = BACK;
        self.heading("Report preview");
        self.text([28,117,828,48],"The report ID is the first 12 characters of the final checksum. Stop sharing before saving. Use a private, unsynced folder. Anyone with a copy can read or change it.",Font::Body,MUTED,BG);
        let report = matchcheck::receipt::render(r).unwrap_or_else(|| "Invalid report".into());
        self.controls.push(Control {
            id: DETAILS,
            rect: [28, 170, 824, 308],
            kind: Kind::Text,
            text: report,
            font: Font::Mono,
            fg: INK,
            bg: WHITE,
        });
        if !app.imported && app.screen != Screen::PairDetails {
            self.check(
                PRIVATE,
                [28, 491, 824, 30],
                "I have stopped sharing and want to save a local copy.",
                app.private,
                BG,
            );
        }
        self.button(
            BACK,
            [28, 555, 167, 48],
            if app.screen == Screen::PairDetails {
                "Back to pair"
            } else {
                "Back to result"
            },
            false,
        );
        if !app.notice.is_empty() {
            self.text(
                [210, 555, 416, 61],
                app.notice.clone(),
                Font::Small,
                if app.positive { TEAL } else { ERROR },
                BG,
            );
        }
        if !app.imported && app.screen != Screen::PairDetails {
            self.button(SAVE, [637, 555, 215, 48], "Save report", true);
        }
    }
    fn open(&mut self, app: &App) {
        self.initial = CODE;
        self.default = VERIFY;
        self.heading("Open a local report");
        self.text([28,121,822,55],"Review an existing MatchCheck text file without scanning. Enter the original referee code. Check the date, window and scope against the event before relying on any observation.",Font::Body,MUTED,BG);
        self.panel([28, 194, 824, 232], WHITE, 10);
        self.text(
            [47, 211, 285, 24],
            "ORIGINAL REFEREE CODE",
            Font::Kicker,
            MUTED,
            WHITE,
        );
        self.edit(CODE, [47, 240, 270, 44], &app.draft.code, 7);
        self.text(
            [354, 210, 420, 25],
            "EXPECTED SCOPE",
            Font::Kicker,
            MUTED,
            WHITE,
        );
        self.text(
            [354, 242, 448, 37],
            app.draft.mode.title(),
            Font::Title,
            INK,
            WHITE,
        );
        let detail = if app.draft.mode.timed() {
            format!(
                "{} to {} UTC. Match the selected log sources and file option.",
                app.draft.from, app.draft.to
            )
        } else {
            "Set the expected scope on the previous screen.".into()
        };
        self.text([48, 302, 762, 48], detail, Font::Body, INK, WHITE);
        self.text([48,353,760,60],"A checksum catches accidental changes. It cannot prove a local record was genuine. Only reports from this version and the past seven days can be reopened.",Font::Body,MUTED,WHITE);
        if app.draft.mode.timed() {
            self.check(
                EXPECT_FILE,
                [29, 430, 813, 29],
                "The original match check included a file. No copy of that binary is needed.",
                app.expected_file,
                BG,
            );
        }
        self.check(
            PRIVATE,
            [29, 463, 813, 29],
            "Sharing is off. I want to open one local report (TXT, up to 16 KiB).",
            app.private,
            BG,
        );
        self.warning(app, 496, 820);
        self.button(BACK_SETUP, [28, 555, 162, 48], "Back to setup", false);
        self.button(VERIFY, [631, 555, 221, 48], "Choose report", true);
    }
    fn help(&mut self) {
        self.initial = BACK_SETUP;
        self.default = BACK_SETUP;
        self.heading("How to run a private check");
        self.panel([28, 130, 824, 389], WHITE, 10);
        for(i,(name,desc))in[
            ("01    Try it on your own","Choose Self-test, confirm both boxes and select Run self-test. No game or code needed. The three Windows settings stay on screen until you start over or close the app."),
            ("02    Choose the scope before sharing","Choose Referee checks to see the other modes. Match review adds local logs. Second PC uses its owner's selected logs. File only checks one binary. Choose files privately."),
            ("03    Share only this window","A referee gives you 6 letters or digits to link a check to the call. Never enter a login code. Meet reporting deadlines first and stop during official holds."),
            ("04    Read the reasons","Green covers the listed scope. Yellow separates review from missing coverage. Red identifies a documented malware fingerprint. No result proves cheating."),
        ].into_iter().enumerate(){
            let y=145+94*i as i32;
            self.text([50,y,774,26],name,Font::Strong,TEAL,WHITE);
            self.text([50,y+29,772,58],desc,Font::Body,INK,WHITE);
        }
        self.text([29,550,575,65],format!("Profiles expire on {EXPIRY}. No automatic retention. Agree on who can see any export and when copies must be deleted."),Font::Small,MUTED,BG);
        self.button(BACK_SETUP, [639, 555, 213, 48], "Back to setup", true);
    }
    fn games(&mut self, app: &App) {
        self.initial = BACK_SETUP;
        self.default = BACK_SETUP;
        self.heading("Choose a game");
        self.text([28,121,820,56],"The selected profile filters Windows records by the game's launch name. Changing games resets the code, scope and selected file.",Font::Body,MUTED,BG);
        for(i,(id,g,detail))in[
            (GAME_WZ,Game::Warzone,"Call of Duty HQ may cover other game modes. Use the original match footage to identify the map and mode."),
            (GAME_CS,Game::CounterStrike,"Windows launch profile for Counter-Strike 2. Check round numbers in the original demo and the event rules."),
            (GAME_OW,Game::Overwatch,"Windows launch profile for Overwatch. Confirm the patch and review the original match in context."),
        ].into_iter().enumerate(){
            let y=185+106*i as i32;
            self.panel([28,y,824,94],WHITE,10);
            self.button(id,[47,y+23,212,48],g.name(),app.draft.game==g);
            self.text([285,y+12,530,21],if app.draft.game==g{"SELECTED"}else{g.profile()},Font::Kicker,TEAL,WHITE);
            self.text([285,y+36,530,54],detail,Font::Small,INK,WHITE);
        }
        self.text([28,538,550,73],"All profiles use the same Windows setup checks. These settings do not establish eligibility. Keep all supported games closed.",Font::Body,MUTED,BG);
        self.button(BACK_SETUP, [640, 555, 212, 48], "Back to setup", false);
    }
    pub fn render(app: &App) -> Self {
        let mut p = Self::base(
            app.draft.game,
            app.draft.self_test && app.screen != Screen::Games,
        );
        match app.screen {
            Screen::Setup => p.setup(app),
            Screen::Running => p.checking(app),
            Screen::Result => p.result(app, app.report.as_ref().expect("finished report")),
            Screen::Pair => p.pair(app, app.report.as_ref().expect("primary report")),
            Screen::PairDetails => p.details(app, app.other.as_ref().expect("second report")),
            Screen::Details => p.details(app, app.report.as_ref().expect("finished report")),
            Screen::Help => p.help(),
            Screen::Open => p.open(app),
            Screen::Games => p.games(app),
            Screen::Reading | Screen::PairReading | Screen::Saving => {
                p.default = 0;
                let read = app.screen != Screen::Saving;
                p.heading(if read {
                    "Opening one private report"
                } else {
                    "Saving a private copy"
                });
                p.text([28,134,807,65],"Keep sharing off until this step finishes. The file stays in the folder you chose. No report is sent to the referee.",Font::Body,MUTED,BG);
                p.initial = if read { STOP } else { 0 };
                if read {
                    p.button(STOP, [628, 555, 223, 48], "Cancel opening", false);
                }
            }
        }
        p
    }
}
