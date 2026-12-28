//! Win32 message handling. Layout is rebuilt on step changes, never a keypress.
//! Keep all user actions on the UI thread and all collection off it.
use super::{
    App, Screen,
    paint::{self, FRAME, Frame, px},
    view::*,
};
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::{Com::*, LibraryLoader::GetModuleHandleW},
        UI::{Controls::*, HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
    core::w,
};
const ACTION: u32 = WM_APP + 121;
const LAYOUT: u32 = WM_APP + 122;
const TICK: usize = 7;
const CLASS: *const u16 = w!("MatchCheck.Main.1");
pub(super) fn text(hwnd: HWND, id: u16) -> String {
    let mut buf = [0u16; 64];
    // SAFETY: short, bounded edit fields of our own window only.
    let count = unsafe { GetDlgItemTextW(hwnd, id as i32, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..count as usize])
}
pub(super) fn checked(hwnd: HWND, id: u16) -> bool {
    unsafe { SendDlgItemMessageW(hwnd, id as i32, BM_GETCHECK, 0, 0) == BST_CHECKED as isize }
}
pub(super) fn uncheck(hwnd: HWND, id: u16) {
    unsafe {
        SendDlgItemMessageW(hwnd, id as i32, BM_SETCHECK, 0, 0);
    }
}
fn dpi(hwnd: HWND) -> u32 {
    unsafe { GetDpiForWindow(hwnd) }.clamp(96, 768)
}
fn child_ids() -> Vec<u16> {
    FRAME.with_borrow(|s| {
        s.as_ref()
            .map_or_else(Vec::new, |f| f.page.controls.iter().map(|c| c.id).collect())
    })
}
fn window_style() -> u32 {
    WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN
}
fn size(dpi: u32, work: RECT) -> (i32, i32, u32) {
    let mut style = window_style();
    let mut w = 0;
    let mut h = 0;
    let max_w = work.right - work.left;
    let max_h = work.bottom - work.top;
    for _ in 0..3 {
        let mut target = RECT {
            right: px(WIDTH, dpi),
            bottom: px(HEIGHT, dpi),
            ..Default::default()
        };
        unsafe {
            AdjustWindowRectExForDpi(&mut target, style, 0, WS_EX_CONTROLPARENT, dpi);
        }
        w = target.right - target.left;
        h = target.bottom - target.top;
        if style & WS_VSCROLL != 0 {
            w += unsafe { GetSystemMetricsForDpi(SM_CXVSCROLL, dpi) };
        }
        if style & WS_HSCROLL != 0 {
            h += unsafe { GetSystemMetricsForDpi(SM_CYHSCROLL, dpi) };
        }
        if w > max_w {
            style |= WS_HSCROLL;
        }
        if h > max_h {
            style |= WS_VSCROLL;
        }
    }
    (w.min(max_w), h.min(max_h), style)
}
fn client(hwnd: HWND) -> RECT {
    let mut r = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut r);
    }
    r
}
fn reset_scroll(hwnd: HWND, dpi: u32) {
    let r = client(hwnd);
    for (bar, full, visible) in [(SB_HORZ, WIDTH, r.right), (SB_VERT, HEIGHT, r.bottom)] {
        let s = SCROLLINFO {
            cbSize: size_of::<SCROLLINFO>() as u32,
            fMask: SIF_PAGE | SIF_RANGE | SIF_POS,
            nMin: 0,
            nMax: px(full, dpi) - 1,
            nPage: visible.max(0) as u32,
            nPos: 0,
            ..Default::default()
        };
        unsafe {
            SetScrollInfo(hwnd, bar, &s, 1);
        }
    }
}
fn move_to(hwnd: HWND, axis: i32, position: i32) {
    let index = usize::from(axis == SB_VERT);
    let s = SCROLLINFO {
        cbSize: size_of::<SCROLLINFO>() as u32,
        fMask: SIF_POS,
        nPos: position,
        ..Default::default()
    };
    let next = unsafe { SetScrollInfo(hwnd, axis, &s, 1) };
    let delta = FRAME.with_borrow_mut(|f| {
        f.as_mut().map_or(0, |fr| {
            let shift = fr.offset[index] - next;
            fr.offset[index] = next;
            shift
        })
    });
    if delta == 0 {
        return;
    }
    let (dx, dy) = if index == 0 { (delta, 0) } else { (0, delta) };
    // Move even fully clipped controls so keyboard navigation can reach them.
    unsafe {
        for id in child_ids() {
            let child = GetDlgItem(hwnd, id as i32);
            let mut r = RECT::default();
            if !child.is_null() && GetWindowRect(child, &mut r) != 0 {
                let mut p = POINT {
                    x: r.left,
                    y: r.top,
                };
                ScreenToClient(hwnd, &mut p);
                SetWindowPos(
                    child,
                    null_mut(),
                    p.x + dx,
                    p.y + dy,
                    0,
                    0,
                    SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOREDRAW,
                );
            }
        }
        RedrawWindow(hwnd, null(), null_mut(), RDW_INVALIDATE | RDW_ALLCHILDREN);
    }
}
fn scroll(hwnd: HWND, axis: i32, action: i32) {
    let mut info = SCROLLINFO {
        cbSize: size_of::<SCROLLINFO>() as u32,
        fMask: SIF_ALL,
        ..Default::default()
    };
    if unsafe { GetScrollInfo(hwnd, axis, &mut info) } == 0 {
        return;
    }
    let step = px(36, dpi(hwnd));
    let position = match action {
        SB_LINEUP => info.nPos - step,
        SB_LINEDOWN => info.nPos + step,
        SB_PAGEUP => info.nPos - info.nPage as i32,
        SB_PAGEDOWN => info.nPos + info.nPage as i32,
        SB_TOP => 0,
        SB_BOTTOM => info.nMax,
        SB_THUMBPOSITION | SB_THUMBTRACK => info.nTrackPos,
        _ => return,
    };
    move_to(hwnd, axis, position);
}
fn reveal_focus(hwnd: HWND) {
    let id = unsafe { GetDlgCtrlID(GetFocus()) } as u16;
    let Some((r, offset)) = FRAME.with_borrow(|fr| {
        let f = fr.as_ref()?;
        let c = f.page.controls.iter().find(|c| c.id == id)?;
        Some((paint::screen_rect(c.rect, f.dpi, f.offset), f.offset))
    }) else {
        return;
    };
    let bounds = client(hwnd);
    for (bar, a, b, len, old) in [
        (SB_HORZ, r.left, r.right, bounds.right, offset[0]),
        (SB_VERT, r.top, r.bottom, bounds.bottom, offset[1]),
    ] {
        if a < 0 {
            move_to(hwnd, bar, old + a - 12);
        } else if b > len {
            move_to(hwnd, bar, old + b - len + 12);
        }
    }
}

pub(super) fn mount(hwnd: HWND, app: &App, dpi: u32, focus: Option<u16>) -> bool {
    let page = Page::render(app);
    let initial = focus
        .filter(|id| page.controls.iter().any(|c| c.id == *id))
        .unwrap_or(page.initial);
    // SAFETY: only the GUI thread destroys its controls. Reentrant paint and
    // notification handlers never borrow App, and WM_COMMAND is queued.
    unsafe {
        let was_visible = IsWindowVisible(hwnd) != 0;
        if was_visible {
            SendMessageW(hwnd, WM_SETREDRAW, 0, 0);
        }
        for id in child_ids() {
            let child = GetDlgItem(hwnd, id as i32);
            if !child.is_null() {
                DestroyWindow(child);
            }
        }
        let frame = Frame::new(page, dpi);
        FRAME.replace(Some(frame));
        reset_scroll(hwnd, dpi);
        let ok = FRAME.with_borrow(|s| {
            let f = s.as_ref().unwrap();
            f.page.controls.iter().all(|c| {
                paint::render_control(hwnd, c, dpi, f.offset, f.font(c.font), f.high_contrast)
            })
        });
        if was_visible {
            SendMessageW(hwnd, WM_SETREDRAW, 1, 0);
        }
        RedrawWindow(
            hwnd,
            null(),
            null_mut(),
            RDW_INVALIDATE | RDW_FRAME | RDW_ERASE | RDW_ALLCHILDREN,
        );
        if was_visible {
            SetFocus(GetDlgItem(hwnd, initial as i32));
            if initial == CODE {
                SendDlgItemMessageW(hwnd, CODE as i32, EM_SETSEL, 0, -1);
            }
        }
        ok
    }
}

/// Progress updates may arrive between mouse-down and mouse-up on Cancel.
/// Retain its HWND, capture, focus and queued actions for the entire run.
pub(super) fn refresh_progress(hwnd: HWND, app: &App) {
    let page = Page::render(app);
    let changes = FRAME.with_borrow_mut(|s| {
        let f = s.as_mut().unwrap();
        let changed = page
            .controls
            .iter()
            .zip(&f.page.controls)
            .filter(|(n, old)| n.id == old.id && n.text != old.text)
            .map(|(n, _)| (n.id, paint::wide(&n.text)))
            .collect::<Vec<_>>();
        f.page = page;
        changed
    });
    unsafe {
        for (id, label) in changes {
            SetDlgItemTextW(hwnd, id as i32, label.as_ptr());
        }
        InvalidateRect(hwnd, null(), 0);
    }
}
unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: called by Windows for our registered class. Message-specific
    // structure pointers live only for this call. No application pointers in
    // user data or asynchronously posted messages.
    unsafe {
        match msg {
            WM_PAINT => {
                paint::paint_client(hwnd);
                return 0;
            }
            WM_ERASEBKGND => return 1,
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORBTN => {
                if let Some(result) =
                    FRAME.with_borrow(|s| s.as_ref()?.ctl_color(w as HDC, l as HWND))
                {
                    return result;
                }
            }
            WM_DRAWITEM if l != 0 && w != 0 => {
                let info = &*(l as *const DRAWITEMSTRUCT);
                if info.CtlType == ODT_BUTTON {
                    FRAME.with_borrow(|s| {
                        if let Some(frame) = s {
                            frame.button(info);
                        }
                    });
                    return 1;
                }
            }
            WM_COMMAND if l != 0 => {
                let id = w as u16;
                let change = (w >> 16) as u32;
                if change == BN_CLICKED && GetDlgItem(hwnd, id as i32) == l as HWND {
                    PostMessageW(hwnd, ACTION, id as usize, l);
                } else if change == EN_CHANGE
                    && matches!(id, START | END)
                    && !GetDlgItem(hwnd, PERMIT as i32).is_null()
                {
                    uncheck(hwnd, PERMIT);
                }
                return 0;
            }
            WM_HSCROLL | WM_VSCROLL if l == 0 => {
                scroll(
                    hwnd,
                    if msg == WM_VSCROLL { SB_VERT } else { SB_HORZ },
                    w as u16 as i32,
                );
                return 0;
            }
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                let d = (w >> 16) as i16;
                let x = msg == WM_MOUSEHWHEEL || GetKeyState(VK_SHIFT as i32) < 0;
                let forward = (d < 0) ^ (msg == WM_MOUSEHWHEEL);
                scroll(
                    hwnd,
                    if x { SB_HORZ } else { SB_VERT },
                    if forward { SB_LINEDOWN } else { SB_LINEUP },
                );
                return 0;
            }
            WM_DPICHANGED if l != 0 => {
                let r = *(l as *const RECT);
                let mut monitor = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                let display = MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST);
                if GetMonitorInfoW(display, &mut monitor) != 0 {
                    let work = monitor.rcWork;
                    let (width, height, style) = size((w as u16 as u32).clamp(96, 768), work);
                    SetWindowLongW(hwnd, GWL_STYLE, (style | WS_VISIBLE) as i32);
                    SetWindowPos(
                        hwnd,
                        null_mut(),
                        r.left.clamp(work.left, work.right - width),
                        r.top.clamp(work.top, work.bottom - height),
                        width,
                        height,
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                    );
                }
                PostMessageW(hwnd, LAYOUT, 0, 0);
                return 0;
            }
            WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => {
                PostMessageW(hwnd, LAYOUT, 0, 0);
                return 0;
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, w, l)
    }
}
pub(super) fn create() -> HWND {
    // SAFETY: one thread owns this class, window and message loop. A manifest
    // also declares per-monitor DPI awareness for real packaged builds.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let common = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&common);
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(proc),
            hInstance: instance,
            // MAKEINTRESOURCEW(1), a numeric resource identifier, never dereferenced.
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hIcon: LoadIconW(instance, std::ptr::without_provenance(1)),
            lpszClassName: CLASS,
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            return null_mut();
        }
        let mut work = RECT::default();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0) == 0 {
            return null_mut();
        }
        let (width, height, style) = size(GetDpiForSystem().clamp(96, 768), work);
        let title = if DEMO {
            w!("MatchCheck  |  DEMO ONLY - synthetic data")
        } else {
            w!("MatchCheck  |  Internal test only")
        };
        CreateWindowExW(
            WS_EX_CONTROLPARENT,
            CLASS,
            title,
            style,
            work.left + (work.right - work.left - width) / 2,
            work.top + (work.bottom - work.top - height) / 2,
            width,
            height,
            null_mut(),
            null_mut(),
            instance,
            null(),
        )
    }
}
fn handle_key(hwnd: HWND, app: &App, key: u16) -> bool {
    let focus = unsafe { GetFocus() };
    let id = unsafe { GetDlgCtrlID(focus) } as u16;
    match key {
        VK_TAB => {
            // Explicit Tab movement preserves owner-drawn button styles.
            unsafe {
                let next =
                    GetNextDlgTabItem(hwnd, focus, (GetKeyState(VK_SHIFT as i32) < 0) as i32);
                if !next.is_null() {
                    SetFocus(next);
                    if matches!(GetDlgCtrlID(next) as u16, CODE | START | END) {
                        SendMessageW(next, EM_SETSEL, 0, -1);
                    }
                    reveal_focus(hwnd);
                }
            }
            true
        }
        VK_RETURN | VK_ESCAPE => {
            let action = if key == VK_ESCAPE {
                match app.screen {
                    Screen::Running | Screen::Reading | Screen::PairReading => STOP,
                    Screen::Details | Screen::Pair | Screen::PairDetails => BACK,
                    Screen::Games | Screen::Open | Screen::Help => BACK_SETUP,
                    _ => return false,
                }
            } else if (200..=300).contains(&id) {
                id
            } else {
                FRAME.with_borrow(|s| s.as_ref().map_or(0, |f| f.page.default))
            };
            if action != 0 {
                unsafe {
                    PostMessageW(
                        hwnd,
                        ACTION,
                        action as usize,
                        GetDlgItem(hwnd, action as i32) as isize,
                    );
                }
            }
            true
        }
        _ => false,
    }
}

fn messages(hwnd: HWND, app: &mut App) -> i32 {
    let mut msg = MSG::default();
    loop {
        // SAFETY: MSG has thread-local lifetime and the queue is owned by us.
        let result = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if result <= 0 {
            return if result < 0 { 1 } else { 0 };
        }
        let mut focus = None;
        let progress = app.screen == Screen::Running && msg.message != LAYOUT;
        let redraw = match msg.message {
            ACTION if msg.hwnd == hwnd => {
                let id = msg.wParam as u16;
                if msg.lParam == 0 || unsafe { GetDlgItem(hwnd, id as i32) } != msg.lParam as HWND {
                    continue;
                }
                if matches!(
                    id,
                    MODE_SETUP | MODE_MATCH | MODE_FILE | MODE_SECOND | CHOOSE | CLEAR | LAST
                ) {
                    focus = Some(id);
                }
                app.action(hwnd, id)
            }
            LAYOUT if msg.hwnd == hwnd => {
                app.snapshot(hwnd);
                focus = Some(unsafe { GetDlgCtrlID(GetFocus()) } as u16);
                true
            }
            WM_TIMER if msg.hwnd == hwnd && msg.wParam == TICK => app.poll(hwnd),
            WM_KEYDOWN if handle_key(hwnd, app, msg.wParam as u16) => false,
            _ => {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                false
            }
        };
        if redraw && progress && app.screen == Screen::Running {
            refresh_progress(hwnd, app);
        } else if redraw && !mount(hwnd, app, dpi(hwnd), focus) {
            return 1;
        }
    }
}
pub fn open() -> i32 {
    // SAFETY: balance COM initialization for standard file dialogs.
    let com = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
    let hwnd = create();
    let mut app = App::new();
    let mut result = 1;
    if !hwnd.is_null() && mount(hwnd, &app, dpi(hwnd), None) {
        unsafe {
            ShowWindow(hwnd, SW_SHOWNORMAL);
            let initial = FRAME.with_borrow(|s| s.as_ref().unwrap().page.initial);
            SetFocus(GetDlgItem(hwnd, initial as i32));
            UpdateWindow(hwnd);
        }
        if unsafe { SetTimer(hwnd, TICK, 80, None) } != 0 {
            result = messages(hwnd, &mut app);
        }
    }
    // Any child job is tied to this process and the session cancellation token.
    drop(app);
    unsafe {
        if !hwnd.is_null() && IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        FRAME.replace(None);
        if com >= 0 {
            CoUninitialize();
        }
    }
    result
}
