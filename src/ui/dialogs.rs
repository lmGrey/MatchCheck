//! Private dialog using only an edit control or one explicit Windows file drop.
//! No directory listing, network browsing or shell file preview is requested.
use matchcheck::{calendar::format_utc, checks::Report};
use std::{path::PathBuf, ptr::null_mut};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::InvalidateRect,
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::{EM_SETLIMITTEXT, EM_SETPASSWORDCHAR},
            Shell::*,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};
#[derive(Clone, Copy)]
pub enum Kind {
    Binary,
    Report,
    Save,
}
fn confirm(wnd: HWND, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: a visible prompt owned by our window, negative answer by default.
    unsafe {
        MessageBoxW(
            wnd,
            wide.as_ptr(),
            w!("MatchCheck  |  Private step"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONINFORMATION,
        ) == IDYES
    }
}
pub fn confirm_private(wnd: HWND) -> bool {
    confirm(
        wnd,
        "File dialogs can reveal private folders and names.\n\nStop sharing first. When ready, select one local file. Do not run or download a suspected file.\n\nIs sharing off and do you want to choose a file?",
    )
}
pub fn confirm_import(wnd: HWND, r: &Report, duplicate: bool) -> bool {
    let mut s = format!(
        "Local, unauthenticated report   /   {}\nCode: {}\nRun: {} UTC\n",
        r.scope.mode.title(),
        r.code,
        format_utc(r.start)
    );
    if duplicate {
        s.push_str("\nAlready reviewed in this session. Do not count it twice.\n");
    }
    if let Some(w) = r.scope.window {
        s += &format!(
            "\nWindow: {} to {} UTC\n",
            format_utc(w.start),
            format_utc(w.end)
        );
    }
    s += &format!(
        "Checks: {}\n\nDo the referee code, scope and time match the original request?",
        r.scope
            .checks()
            .iter()
            .map(|i| i.title())
            .collect::<Vec<_>>()
            .join(", ")
    );
    confirm(wnd, &s)
}

const TEMPLATE: *const u16 = std::ptr::without_provenance(100);
const INPUT: i32 = 604;
const REVEAL: i32 = 605;
const STATUS: i32 = 606;
const LIMIT: usize = 1024;
struct Choice {
    kind: Kind,
    result: Option<PathBuf>,
}
thread_local! {static CHOICE:std::cell::RefCell<Option<Choice>>=const{std::cell::RefCell::new(None)};}

fn parse(kind: Kind, path: &str) -> Option<PathBuf> {
    let text = path
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(path);
    if text.encode_utf16().count() > LIMIT || text.contains(['\r', '\n', '\0']) {
        return None;
    }
    let full = match kind {
        Kind::Save => {
            // String concatenation only. Do not let path joining normalize
            // untrusted control characters, ambiguous components or prefixes.
            let folder = text.strip_suffix('\\').unwrap_or(text);
            let stamp = format_utc(matchcheck::calendar::now())
                .replace([':', '-'], "")
                .replace(' ', "-");
            format!(r"{folder}\MatchCheck-{stamp}.txt")
        }
        _ => text.to_owned(),
    };
    matchcheck::filecheck::valid_selection(&full, matches!(kind, Kind::Binary))
        .then(|| PathBuf::from(full))
}
fn label(wnd: HWND, id: i32, s: &str) {
    unsafe {
        SetDlgItemTextW(wnd, id, super::paint::wide(s).as_ptr());
    }
}
fn selected(wnd: HWND) -> Option<PathBuf> {
    let mut b = [0u16; LIMIT + 4];
    let n = unsafe { GetDlgItemTextW(wnd, INPUT, b.as_mut_ptr(), b.len() as i32) };
    let s = String::from_utf16(&b[..n as usize]).ok()?;
    CHOICE.with_borrow(|c| parse(c.as_ref()?.kind, &s))
}
unsafe extern "system" fn choose_proc(wnd: HWND, message: u32, w: WPARAM, _l: LPARAM) -> isize {
    // SAFETY: Windows owns the controls and the drop data only until DragFinish.
    // No path is dereferenced or passed back to Explorer.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let Some(kind) = CHOICE.with_borrow(|c| c.as_ref().map(|c| c.kind)) else {
                    return 0;
                };
                let (prompt, button) = match kind {
                    Kind::Binary => (
                        "Choose one local EXE, DLL or SYS file up to 256 MiB. The file will only be read if you later authorize the check.",
                        "Use file",
                    ),
                    Kind::Report => (
                        "Choose a local MatchCheck TXT report up to 16 KiB. MatchCheck will check the format, scope, code and date before displaying it.",
                        "Open report",
                    ),
                    Kind::Save => (
                        "Choose a folder for a new MatchCheck text report. The name includes the time in UTC. Existing files cannot be replaced.",
                        "Save to folder",
                    ),
                };
                label(wnd, 602, prompt);
                label(wnd, IDOK, button);
                DragAcceptFiles(wnd, 1);
                SendDlgItemMessageW(wnd, INPUT, EM_SETLIMITTEXT, LIMIT + 3, 0);
                return 1;
            }
            WM_DROPFILES => {
                let drop = w as HDROP;
                let mut path = [0u16; LIMIT + 1];
                let count = DragQueryFileW(drop, u32::MAX, null_mut(), 0);
                let mut ok = false;
                if count == 1 {
                    let len = DragQueryFileW(drop, 0, null_mut(), 0);
                    if (1..=LIMIT as u32).contains(&len) {
                        ok = DragQueryFileW(drop, 0, path.as_mut_ptr(), path.len() as u32) == len;
                    }
                }
                DragFinish(drop);
                if ok {
                    SetDlgItemTextW(wnd, INPUT, path.as_ptr());
                    label(
                        wnd,
                        STATUS,
                        "One item selected. Confirm it privately before continuing.",
                    );
                } else {
                    label(wnd, INPUT, "");
                    label(
                        wnd,
                        STATUS,
                        "Drop exactly one local item with a shorter path.",
                    );
                }
                return 1;
            }
            WM_COMMAND => match i32::from(w as u16) {
                IDOK => {
                    if let Some(path) = selected(wnd) {
                        CHOICE.with_borrow_mut(|c| {
                            if let Some(c) = c {
                                c.result = Some(path);
                            }
                        });
                        EndDialog(wnd, IDOK as isize);
                    } else {
                        label(
                            wnd,
                            STATUS,
                            "Use one full local path of the requested type. Shortcuts, special paths and multiple items are unsupported.",
                        );
                    }
                    return 1;
                }
                IDCANCEL => {
                    EndDialog(wnd, IDCANCEL as isize);
                    return 1;
                }
                REVEAL => {
                    let mask = if super::native::checked(wnd, REVEAL as u16) {
                        0
                    } else {
                        0x25cf
                    };
                    SendDlgItemMessageW(wnd, INPUT, EM_SETPASSWORDCHAR, mask, 0);
                    InvalidateRect(GetDlgItem(wnd, INPUT), std::ptr::null(), 1);
                    return 1;
                }
                _ => {}
            },
            _ => {}
        }
        0
    }
}
pub fn choose(hwnd: HWND, kind: Kind) -> Option<PathBuf> {
    if CHOICE.with_borrow(Option::is_some) {
        return None;
    }
    CHOICE.replace(Some(Choice { kind, result: None }));
    let r = unsafe {
        DialogBoxParamW(
            GetModuleHandleW(std::ptr::null()),
            TEMPLATE,
            hwnd,
            Some(choose_proc),
            0,
        )
    };
    let selected = CHOICE.take()?.result;
    if r == IDOK as isize { selected } else { None }
}

#[cfg(feature = "ui-harness")]
pub fn verify_private(hwnd: HWND) {
    use windows_sys::Win32::UI::Controls::EM_GETPASSWORDCHAR;
    for kind in [Kind::Binary, Kind::Report, Kind::Save] {
        CHOICE.replace(Some(Choice { kind, result: None }));
        unsafe {
            let dlg = CreateDialogParamW(
                GetModuleHandleW(std::ptr::null()),
                TEMPLATE,
                hwnd,
                Some(choose_proc),
                0,
            );
            assert!(!dlg.is_null() && IsWindowVisible(dlg) == 0);
            assert_ne!(SendDlgItemMessageW(dlg, INPUT, EM_GETPASSWORDCHAR, 0, 0), 0);
            for value in [
                r"\\server\private\file.exe",
                r"C:\..\folder\name.dll",
                "",
                r"C:\nul\file.txt",
            ] {
                label(dlg, INPUT, value);
                assert!(selected(dlg).is_none());
            }
            let path = match kind {
                Kind::Binary => r#""C:\Test Ü\file.exe""#,
                Kind::Save => r"C:\Test Ü\",
                Kind::Report => r"C:\Test Ü\report.txt",
            };
            label(dlg, INPUT, path);
            assert!(selected(dlg).unwrap().starts_with(r"C:\Test Ü"));
            DestroyWindow(dlg);
        }
        CHOICE.take();
    }
}
