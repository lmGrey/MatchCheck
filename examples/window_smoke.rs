//! Test the packaged EXE from a fresh extraction. Only its own new UI
//! thread is queried. No enumeration of other windows and no Run action.
#[cfg(windows)]
fn main() {
    use std::{
        os::windows::ffi::OsStrExt,
        path::PathBuf,
        ptr::{null, null_mut},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{Foundation::*, System::Threading::*, UI::WindowsAndMessaging::*};
    unsafe extern "system" fn find(hwnd: HWND, context: LPARAM) -> i32 {
        let mut title = [0u16; 90];
        // SAFETY: enumeration is restricted to the thread we just created.
        let len = unsafe { GetClassNameW(hwnd, title.as_mut_ptr(), title.len() as i32) };
        if len > 0 && String::from_utf16_lossy(&title[..len as usize]) == "MatchCheck.Main.1" {
            // SAFETY: enumerating synchronously with a live &mut HWND.
            unsafe {
                *(context as *mut HWND) = hwnd;
            }
            return 0;
        }
        1
    }
    fn until(mut ready: impl FnMut() -> bool, reason: &str) {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(8), "{reason}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = root.join(r"target\player-smoke\测试 MatchCheck é\MatchCheck.exe");
    let compiled = root.join(r"target\player\release\matchcheck.exe");
    let bytes =
        std::fs::read(&path).expect("Run tools/smoke.ps1 to extract the internal build first");
    assert_eq!(bytes.len(), compiled.metadata().unwrap().len() as usize);
    assert!(bytes == std::fs::read(compiled).unwrap());
    let image: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let folder: Vec<_> = path
        .parent()
        .unwrap()
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: SW_HIDE as u16,
        ..Default::default()
    };
    let mut target = PROCESS_INFORMATION::default();
    struct Owned(PROCESS_INFORMATION);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: just the smoke-test child and initial thread handles.
            unsafe {
                if WaitForSingleObject(self.0.hProcess, 50) == WAIT_TIMEOUT {
                    TerminateProcess(self.0.hProcess, 2);
                    WaitForSingleObject(self.0.hProcess, 2000);
                }
                CloseHandle(self.0.hProcess);
                CloseHandle(self.0.hThread);
            }
        }
    }
    let start = Instant::now();
    // SAFETY: verified absolute test image and folder, no inherited handles.
    unsafe {
        assert_ne!(
            CreateProcessW(
                image.as_ptr(),
                null_mut(),
                null(),
                null(),
                0,
                0,
                null(),
                folder.as_ptr(),
                &startup,
                &mut target
            ),
            0
        );
        let owned = Owned(target);
        let mut hwnd: HWND = null_mut();
        until(
            || {
                EnumThreadWindows(owned.0.dwThreadId, Some(find), (&raw mut hwnd) as isize);
                !hwnd.is_null() && !GetDlgItem(hwnd, 213).is_null()
            },
            "Expected the prepared window",
        );
        assert_eq!(IsWindowVisible(hwnd), 0);
        let started = start.elapsed().as_millis();
        let mut id = 0;
        let thread = GetWindowThreadProcessId(hwnd, &mut id);
        assert_eq!((thread, id), (owned.0.dwThreadId, owned.0.dwProcessId));
        let mut text = [0u16; 100];
        let len = GetWindowTextW(hwnd, text.as_mut_ptr(), 100);
        assert!(String::from_utf16_lossy(&text[..len as usize]).contains("Internal test only"));
        for hidden in [101, 211, 212, 220, 226, 230] {
            assert!(GetDlgItem(hwnd, hidden).is_null());
        }
        for (click, arrives) in [
            (210, 101),
            (233, 213),
            (217, 225),
            (225, 213),
            (210, 226),
            (226, 228),
            (228, 213),
            (211, 102),
            (230, 108),
            (212, 221),
            (210, 211),
        ] {
            assert!(matches!(
                click,
                217 | 225 | 226 | 228 | 211 | 230 | 212 | 210 | 233
            ));
            let button = GetDlgItem(hwnd, click);
            assert!(!button.is_null(), "Missing navigation control {click}");
            // Some pages share control IDs. Wait for the *new* page's last
            // control, never a sibling still being destroyed on the old one.
            let last = if matches!(click, 217 | 226) { 225 } else { 213 };
            let old_last = GetDlgItem(hwnd, last);
            assert_ne!(PostMessageW(button, BM_CLICK, 0, 0), 0);
            until(
                || {
                    let mounted = GetDlgItem(hwnd, last);
                    !mounted.is_null()
                        && mounted != old_last
                        && GetDlgItem(hwnd, click) != button
                        && !GetDlgItem(hwnd, arrives).is_null()
                },
                &format!("Navigation from {click} to {arrives} did not finish"),
            );
            if click == 233 {
                assert!(GetDlgItem(hwnd, 101).is_null());
            }
            if click == 230 {
                assert!(GetDlgItem(hwnd, 107).is_null());
            }
        }
        assert_eq!(IsWindowVisible(hwnd), 0);
        assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);
        assert_eq!(WaitForSingleObject(owned.0.hProcess, 5000), WAIT_OBJECT_0);
        let mut exit = 1;
        assert_ne!(GetExitCodeProcess(owned.0.hProcess, &mut exit), 0);
        assert_eq!(exit, 0);
        println!(
            "PASS. Prepared hidden player UI in {started} ms, 11 navigation actions, orderly close. No scan requested."
        );
    }
}
#[cfg(not(windows))]
fn main() {}
