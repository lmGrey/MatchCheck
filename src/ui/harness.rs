//! QA-only. All windows stay hidden. Capture renders our own controls into
//! memory. This does not read the desktop or the pixels of any other program.
use super::{
    paint::{FRAME, px, wide},
    *,
};
use std::{
    fmt::Write,
    fs,
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::Win32::{Foundation::*, Graphics::Gdi::*, UI::WindowsAndMessaging::*};
thread_local! {static OVERFLOW:std::cell::RefCell<String>=const{std::cell::RefCell::new(String::new())};}
const OUT: &str = "target/qa-screens";
#[path = "bench.rs"]
mod bench;

pub(super) fn exercise() -> i32 {
    if fs::create_dir_all(OUT).is_err() {
        return 5;
    }
    std::panic::set_hook(Box::new(|info| {
        let _ = fs::write(format!("{OUT}/status.txt"), format!("FAIL - {info}"));
    }));
    let job = if std::env::var_os("MATCHCHECK_BENCH").is_some() {
        bench::measure
    } else {
        verify
    };
    if std::panic::catch_unwind(job).is_err() {
        return 3;
    }
    0
}
fn set(hwnd: HWND, id: u16, s: &str) {
    assert_ne!(
        unsafe { SetDlgItemTextW(hwnd, id as i32, wide(s).as_ptr()) },
        0
    );
}
fn check(hwnd: HWND, id: u16) {
    unsafe {
        SendDlgItemMessageW(hwnd, id as i32, BM_SETCHECK, 1, 0);
    }
    assert!(native::checked(hwnd, id));
}
fn step(hwnd: HWND, app: &mut App, id: u16) {
    if app.screen == Screen::Setup
        && app.draft.self_test
        && matches!(id, GAMES | MODE_MATCH | MODE_FILE | MODE_SECOND | OPEN)
    {
        step(hwnd, app, MODE_SETUP);
        assert!(!app.draft.self_test);
    }
    assert!(!unsafe { GetDlgItem(hwnd, id as i32) }.is_null());
    assert!(app.action(hwnd, id));
    assert!(native::mount(hwnd, app, 96, None));
}
fn run(hwnd: HWND, app: &mut App, expected: Outcome, log: &mut String) {
    let timer = Instant::now();
    if app.draft.self_test {
        for id in [
            CODE,
            START,
            END,
            CHOOSE,
            SYSMON,
            INTEGRITY,
            DEFENDER,
            GAMES,
            MODE_MATCH,
            MODE_FILE,
            MODE_SECOND,
            OPEN,
        ] {
            assert!(unsafe { GetDlgItem(hwnd, id as i32) }.is_null());
        }
        assert!(app.draft.code.is_empty() && app.file.is_none());
    } else {
        set(hwnd, CODE, "WZ742Q");
    }
    check(hwnd, PERMIT);
    check(hwnd, SHARE);
    step(hwnd, app, RUN);
    assert_eq!(app.screen, Screen::Running, "Stopped: {}", app.notice);
    while app.screen == Screen::Running {
        assert!(
            timer.elapsed() < Duration::from_secs(12),
            "Fixture timed out"
        );
        app.tick();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(app.screen, Screen::Result, "Finished: {}", app.notice);
    let r = app.report.as_ref().unwrap();
    assert_eq!(r.outcome(), expected);
    if app.draft.self_test {
        assert_eq!(r.scope.mode, Mode::Setup);
        assert_eq!(
            r.scope.checks(),
            [Check::Firmware, Check::Tpm, Check::SecureBoot]
        );
        let page = Page::render(app);
        assert!(page.controls.iter().all(|c| {
            !matches!(c.id, REVIEW | PAIR | SAVE)
                && !c.text.contains(&r.code)
                && !c
                    .text
                    .to_uppercase()
                    .contains(&r.scope.game.name().to_uppercase())
                && !c.text.contains("Report ID")
        }));
        writeln!(
            log,
            "Self-test {expected:?} - {} settings in {} ms",
            r.items.len(),
            timer.elapsed().as_millis()
        )
        .unwrap();
        assert!(native::mount(hwnd, app, 96, None));
        return;
    }
    let doc = receipt::render(r).unwrap();
    assert!(
        doc.contains("DEMO FICTITIOUS DATA ONLY")
            && !doc.contains("fixture-")
            && !doc.contains("QA-PRIVATE")
    );
    assert_eq!(
        receipt::read(
            doc.as_bytes(),
            "WZ742Q",
            r.scope.mode,
            r.scope.game,
            calendar::now()
        )
        .as_ref(),
        Ok(r)
    );
    writeln!(
        log,
        "{:?} {:?} - {} checks in {} ms",
        r.scope.mode,
        expected,
        r.items.len(),
        timer.elapsed().as_millis()
    )
    .unwrap();
    assert!(native::mount(hwnd, app, 96, None));
}
fn verify() {
    let hwnd = native::create();
    assert!(!hwnd.is_null());
    let mut a = App::new();
    let mut log = String::new();
    let pages = std::cell::Cell::new(0);
    let snap = |a: &App, name: &str| {
        pages.set(pages.get() + 1);
        for dpi in [96, 120, 144, 192] {
            assert!(native::mount(hwnd, a, dpi, None));
            capture(hwnd, dpi, name);
        }
        assert!(native::mount(hwnd, a, 96, None));
        verify_tabs(hwnd);
        if matches!(a.screen, Screen::Result) {
            // Exercise system-color drawing without changing desktop settings.
            FRAME.with_borrow_mut(|s| s.as_mut().unwrap().high_contrast = true);
            capture(hwnd, 96, &format!("system-{name}"));
            assert!(native::mount(hwnd, a, 96, None));
        }
    };
    assert!(a.draft.self_test);
    snap(&a, "self-test");
    dialogs::verify_private(hwnd);
    matchcheck::run::simulate_game_launch();
    step(hwnd, &mut a, HELP);
    snap(&a, "help");
    step(hwnd, &mut a, BACK_SETUP);
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Confirm") && a.running.is_none());
    check(hwnd, PERMIT);
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Confirm") && a.running.is_none());
    run(hwnd, &mut a, Outcome::Green, &mut log);
    snap(&a, "self-result");
    assert!(!a.action(hwnd, REVIEW) && !a.action(hwnd, SAVE));
    step(hwnd, &mut a, NEW);
    assert!(a.draft.self_test && a.report.is_none() && !a.draft.permit && !a.draft.share);
    step(hwnd, &mut a, MODE_MATCH);
    check(hwnd, SYSMON);
    check(hwnd, PERMIT);
    check(hwnd, SHARE);
    set(hwnd, CODE, "ABC123");
    a.file = Some(PathBuf::from("fixture-green.exe"));
    step(hwnd, &mut a, SELF_TEST);
    assert!(
        a.draft.self_test
            && a.draft.code.is_empty()
            && a.file.is_none()
            && !a.draft.sysmon
            && !a.draft.permit
            && !a.draft.share
    );
    check(hwnd, PERMIT);
    check(hwnd, SHARE);
    step(hwnd, &mut a, MODE_SETUP);
    assert!(!a.draft.self_test && !a.draft.permit && !a.draft.share);
    snap(&a, "setup");
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Enter") && a.running.is_none());
    set(hwnd, CODE, "ABC123");
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Confirm") && a.running.is_none());
    check(hwnd, PERMIT);
    check(hwnd, SHARE);
    step(hwnd, &mut a, RUN);
    assert_eq!(a.screen, Screen::Running);
    snap(&a, "running");
    let stop = unsafe { GetDlgItem(hwnd, STOP as i32) };
    let then = Instant::now();
    assert!(a.action(hwnd, STOP));
    native::refresh_progress(hwnd, &a);
    assert_eq!(stop, unsafe { GetDlgItem(hwnd, STOP as i32) });
    while a.cancelling {
        assert!(then.elapsed() < Duration::from_secs(1));
        a.tick();
        std::thread::sleep(Duration::from_millis(2));
    }
    writeln!(
        &mut log,
        "Cancelled in {} ms. Cancel handle preserved.",
        then.elapsed().as_millis()
    )
    .unwrap();
    assert!(a.report.is_none() && a.running.is_none() && !a.draft.permit);
    assert_eq!(a.screen, Screen::Setup);
    snap(&a, "cancelled");
    step(hwnd, &mut a, MODE_SETUP);
    run(hwnd, &mut a, Outcome::Green, &mut log);
    snap(&a, "green");
    step(hwnd, &mut a, REVIEW);
    step(hwnd, &mut a, SAVE);
    assert!(a.notice.starts_with("Stop sharing"));
    a.transfer(Screen::Saving, || Transfer::Saved(Ok(())));
    snap(&a, "saving");
    assert!(a.poll(hwnd) && a.positive && a.screen == Screen::Details && !a.private);
    assert!(native::mount(hwnd, &a, 96, None));
    step(hwnd, &mut a, BACK);
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_MATCH);
    set(hwnd, CODE, "ABC123");
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Select at least"));
    check(hwnd, SYSMON);
    check(hwnd, PERMIT);
    set(hwnd, START, "not a date");
    assert!(!native::checked(hwnd, PERMIT));
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Use UTC"));
    step(hwnd, &mut a, LAST);
    check(hwnd, INTEGRITY);
    a.snapshot(hwnd);
    snap(&a, "match");
    run(hwnd, &mut a, Outcome::Incomplete, &mut log);
    snap(&a, "incomplete");
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_MATCH);
    check(hwnd, INTEGRITY);
    a.file = Some(PathBuf::from("fixture-green.exe"));
    run(hwnd, &mut a, Outcome::Incomplete, &mut log);
    let r = a.report.as_ref().unwrap();
    assert!(matches!(r.items[3].value,Value::Decisions{links,..} if links.file_audits==1));
    snap(&a, "policy-only");
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_MATCH);
    for id in [SYSMON, INTEGRITY, DEFENDER] {
        check(hwnd, id);
    }
    a.file = Some(PathBuf::from("fixture-green.exe"));
    a.snapshot(hwnd);
    snap(&a, "match-all");
    run(hwnd, &mut a, Outcome::Review, &mut log);
    snap(&a, "review");
    step(hwnd, &mut a, REVIEW);
    snap(&a, "details");
    fs::write(
        format!("{OUT}/demo-report.txt"),
        receipt::render(a.report.as_ref().unwrap()).unwrap(),
    )
    .unwrap();
    step(hwnd, &mut a, BACK);
    a.imported = true;
    snap(&a, "review-imported");
    let primary = a.report.as_ref().unwrap().clone();
    let window = primary.scope.window.unwrap();
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_SECOND);
    assert!(unsafe { GetDlgItem(hwnd, INTEGRITY as i32) }.is_null());
    set(hwnd, START, &calendar::format_utc(window.start));
    set(hwnd, END, &calendar::format_utc(window.end));
    check(hwnd, SYSMON);
    check(hwnd, DEFENDER);
    a.snapshot(hwnd);
    snap(&a, "second");
    run(hwnd, &mut a, Outcome::Review, &mut log);
    snap(&a, "second-result");
    let other = a.report.as_ref().unwrap();
    assert_eq!(other.scope.checks(), vec![Check::Starts, Check::Defender]);
    let doc = receipt::render(other).unwrap();
    // Returning to an already opened match result. All file bytes below
    // are synthetic and enter the same async receipt path as an import.
    a.reset();
    a.screen = Screen::Result;
    a.draft.self_test = false;
    a.report = Some(primary.clone());
    a.imported = true;
    assert!(native::mount(hwnd, &a, 96, None));
    step(hwnd, &mut a, PAIR);
    snap(&a, "compare");
    step(hwnd, &mut a, PAIR_LOAD);
    assert!(a.notice.starts_with("Stop sharing"));
    a.accept_pair(receipt::render(&primary).unwrap().as_bytes());
    assert!(a.other.is_none() && a.notice.starts_with("The role"));
    snap(&a, "wrong-role");
    a.transfer(Screen::PairReading, move || {
        Transfer::Paired(Ok(doc.into_bytes()))
    });
    snap(&a, "pair-reading");
    let wait = Instant::now();
    while !a.poll(hwnd) {
        assert!(wait.elapsed() < Duration::from_secs(2));
        std::thread::yield_now();
    }
    assert!(a.other.is_some() && a.screen == Screen::Pair);
    snap(&a, "paired");
    step(hwnd, &mut a, REVIEW);
    assert!(unsafe { GetDlgItem(hwnd, SAVE as i32) }.is_null());
    snap(&a, "second-details");
    step(hwnd, &mut a, BACK);
    step(hwnd, &mut a, BACK);
    assert!(a.other.is_none() && a.report == Some(primary));
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_FILE);
    snap(&a, "file");
    set(hwnd, CODE, "ABC123");
    step(hwnd, &mut a, RUN);
    assert!(a.notice.starts_with("Choose a single"));
    a.file = Some(PathBuf::from("fixture-red.exe"));
    run(hwnd, &mut a, Outcome::Red, &mut log);
    snap(&a, "red");
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_FILE);
    a.file = Some(PathBuf::from("fixture-amber.dll"));
    run(hwnd, &mut a, Outcome::Review, &mut log);
    snap(&a, "unverified-file");
    step(hwnd, &mut a, NEW);
    step(hwnd, &mut a, MODE_MATCH);
    check(hwnd, SYSMON);
    step(hwnd, &mut a, OPEN);
    step(hwnd, &mut a, VERIFY);
    assert!(a.notice.starts_with("Stop sharing"));
    snap(&a, "open");
    let scope = a.draft.scope(false).unwrap();
    a.transfer(Screen::Reading, move || {
        Transfer::Loaded(scope, Ok(b"not a report".to_vec()))
    });
    snap(&a, "reading");
    assert!(a.poll(hwnd) && a.screen == Screen::Open && a.report.is_none() && !a.private);
    assert!(a.notice.starts_with("Report format"));
    assert!(native::mount(hwnd, &a, 96, None));
    step(hwnd, &mut a, BACK_SETUP);
    step(hwnd, &mut a, GAMES);
    snap(&a, "games");
    step(hwnd, &mut a, GAME_CS);
    assert!(a.file.is_none() && !a.draft.permit && a.draft.code.is_empty() && !a.draft.sysmon);
    snap(&a, "cs-setup");
    run(hwnd, &mut a, Outcome::Green, &mut log);
    assert_eq!(a.report.as_ref().unwrap().scope.game, Game::CounterStrike);
    step(hwnd, &mut a, NEW);
    assert_eq!(a.draft.game, Game::CounterStrike);
    step(hwnd, &mut a, GAMES);
    step(hwnd, &mut a, GAME_OW);
    step(hwnd, &mut a, MODE_MATCH);
    check(hwnd, INTEGRITY);
    run(hwnd, &mut a, Outcome::Incomplete, &mut log);
    assert_eq!(a.report.as_ref().unwrap().scope.game, Game::Overwatch);
    snap(&a, "ow-incomplete");
    assert_eq!(unsafe { IsWindowVisible(hwnd) }, 0);
    unsafe {
        DestroyWindow(hwnd);
    }
    FRAME.replace(None);
    OVERFLOW.with_borrow(|s| assert!(s.is_empty(), "{s}"));
    fs::write(
        format!("{OUT}/status.txt"),
        format!(
            "PASS - {} pages at 96, 120, 144 and 192 DPI. Synthetic only.\n{log}",
            pages.get()
        ),
    )
    .unwrap();
}

fn verify_tabs(hwnd: HWND) {
    let ids = FRAME.with_borrow(|s| {
        s.as_ref()
            .unwrap()
            .page
            .controls
            .iter()
            .filter(|c| c.kind != view::Kind::Label)
            .map(|c| c.id)
            .collect::<Vec<_>>()
    });
    if ids.is_empty() {
        return;
    }
    // Check both directions in the real Win32 child order.
    unsafe {
        for (i, id) in ids.iter().enumerate() {
            let child = GetDlgItem(hwnd, *id as i32);
            assert_ne!(GetWindowLongW(child, GWL_STYLE) as u32 & WS_TABSTOP, 0);
            let next = GetNextDlgTabItem(hwnd, child, 0);
            let prior = GetNextDlgTabItem(hwnd, child, 1);
            assert_eq!(GetDlgCtrlID(next), i32::from(ids[(i + 1) % ids.len()]));
            assert_eq!(
                GetDlgCtrlID(prior),
                i32::from(ids[(i + ids.len() - 1) % ids.len()])
            );
        }
    }
}

fn capture(hwnd: HWND, dpi: u32, name: &str) {
    let (w, h) = (px(WIDTH, dpi), px(HEIGHT, dpi));
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = null_mut();
    // SAFETY: the bitmap remains selected and allocated until the read ends.
    // The only HWNDs printed are our own known children. No desktop capture.
    unsafe {
        let dc = CreateCompatibleDC(null_mut());
        assert!(!dc.is_null());
        let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        assert!(!bitmap.is_null() && !bits.is_null());
        let prior = SelectObject(dc, bitmap);
        FRAME.with_borrow(|s|{
            let f=s.as_ref().unwrap();
            f.background(dc,&RECT{right:w,bottom:h,..Default::default()});
            for c in &f.page.controls{
                let child=GetDlgItem(hwnd,c.id as i32);
                let mut r=RECT::default();
                assert_ne!(GetWindowRect(child,&mut r),0);
                let mut p=POINT{x:r.left,y:r.top};
                ScreenToClient(hwnd,&mut p);
                let (width,height)=(r.right-r.left,r.bottom-r.top);
                assert!(p.x>=0&&p.y>=0&&p.x+width<=w&&p.y+height<=h,"{name} / {:?} bounds",c.text);
                let saved=SaveDC(dc);
                SelectObject(dc,f.font(c.font));
                if matches!(c.kind,Kind::Button|Kind::Check(_)|Kind::Label) {
                    let budget=width-px(match c.kind{Kind::Button=>10,Kind::Check(_)=>25,_=>0},dpi);
                    let mut needed=RECT{right:budget,..Default::default()};
                    let opts=if c.kind==Kind::Label{DT_WORDBREAK}else{DT_SINGLELINE};
                    DrawTextW(dc,wide(&c.text).as_ptr(),-1,&mut needed,DT_NOPREFIX|DT_CALCRECT|opts);
                    if needed.bottom>height || needed.right>budget{
                        OVERFLOW.with_borrow_mut(|s|writeln!(s,"{name} {dpi} dpi {budget}x{height} available vs {}x{} required for {:?}",needed.right,needed.bottom,c.text).unwrap());
                    }
                }
                SetViewportOrgEx(dc,p.x,p.y,null_mut());
                IntersectClipRect(dc,0,0,width,height);
                SendMessageW(child,WM_PRINT,dc as usize,(PRF_CLIENT|PRF_ERASEBKGND)as isize);
                RestoreDC(dc,saved);
            }
        });
        GdiFlush();
        if dpi == 96 {
            let size = (4 * w * h) as u32;
            let mut data = b"BM".to_vec();
            for v in [
                54 + size,
                0,
                54,
                40,
                w as u32,
                (-h) as u32,
                1 + 32 * 65536,
                0,
                size,
                0,
                0,
                0,
                0,
            ] {
                data.extend(v.to_le_bytes());
            }
            data.extend(std::slice::from_raw_parts(bits.cast::<u8>(), size as usize));
            fs::write(format!("{OUT}/{name}.bmp"), data).unwrap();
        }
        SelectObject(dc, prior);
        DeleteObject(bitmap);
        DeleteDC(dc);
    }
}
