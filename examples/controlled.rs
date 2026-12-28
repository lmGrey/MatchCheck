//! Windows-only, test-only. Never link the live collector. The outer process
//! launches this same fixture program under a fresh temporary AppContainer
//! SID, without capabilities, handle inheritance, shell or inherited secrets.
//! See tools/controlled.ps1 for the two inert access-control fixtures.
#![cfg(all(windows, feature = "ui-harness"))]
use matchcheck::{
    calendar,
    checks::*,
    isolate,
    model::*,
    platform, receipt,
    run::{self, Request, Update},
};
use std::{
    env, fs,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{from_ref, null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, Isolation::*, *},
    System::{SystemServices::SECURITY_MANDATORY_LOW_RID, Threading::*},
};
fn ok(v: i32) {
    assert_ne!(v, 0, "Windows error: {}", std::io::Error::last_os_error());
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

// Only a profile successfully created for this invocation is eligible for deletion.
struct Profile(Vec<u16>);
impl Profile {
    fn new(nonce: &str, sid: &Sid) -> Self {
        let name = wide(&format!("MatchCheck.Test.{nonce}"));
        let description = wide("MatchCheck inert test");
        let mut created = null_mut();
        // SAFETY: all strings are NUL-terminated and zero capabilities are requested.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                description.as_ptr(),
                description.as_ptr(),
                null(),
                0,
                &mut created,
            )
        };
        assert_eq!(hr, 0, "Could not create the isolated QA profile: {hr:#x}");
        let profile = Self(name);
        let actual = Sid(created);
        assert!(!actual.0.is_null() && unsafe { EqualSid(sid.0, actual.0) } != 0);
        profile
    }
}
impl Drop for Profile {
    fn drop(&mut self) {
        // SAFETY: profile name is a GUID-qualified private name, never preexisting.
        let hr = unsafe { DeleteAppContainerProfile(self.0.as_ptr()) };
        if hr != 0 {
            eprintln!(
                "QA profile cleanup failed {hr:#x} for {}",
                String::from_utf16_lossy(&self.0)
            );
            if !std::thread::panicking() {
                panic!("Could not remove temporary test profile");
            }
        } else {
            println!("PASS  Temporary AppContainer profile removed");
        }
    }
}

struct Sid(PSID);
impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: the SID was allocated by the userenv derivation function.
        unsafe {
            FreeSid(self.0);
        }
    }
}
impl Sid {
    fn derive(nonce: &str) -> Self {
        assert!(nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut ptr = null_mut();
        let name = wide(&format!("MatchCheck.Test.{nonce}"));
        // SAFETY: the API takes one NUL-terminated name and fills the pointer.
        assert_eq!(
            unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut ptr) },
            0
        );
        assert!(!ptr.is_null());
        Self(ptr)
    }
    fn text(&self) -> String {
        let mut ptr = null_mut();
        // SAFETY: on success, the returned NUL-terminated SID string is owned
        // until LocalFree. There is no user-provided buffer.
        unsafe {
            ok(ConvertSidToStringSidW(self.0, &mut ptr));
            let mut n = 0;
            while *ptr.add(n) != 0 {
                n += 1;
            }
            let result = String::from_utf16(std::slice::from_raw_parts(ptr, n)).unwrap();
            LocalFree(ptr.cast());
            result
        }
    }
}

fn token(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Vec<usize> {
    let mut buf = vec![0usize; 512];
    let mut used = 0;
    // SAFETY: aligned owned memory stays fixed while Windows fills it. No
    // interior pointer is retained after dropping the returned vector.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            if class == TokenElevation || class == TokenIsAppContainer {
                4
            } else {
                size_of_val(&buf[..]) as u32
            },
            &mut used,
        ) == 0
        {
            std::process::exit(200000 + class * 1000 + GetLastError() as i32)
        }
    }
    assert!((4..=4096).contains(&used));
    buf
}
fn restricted(expected: Option<&Sid>) {
    let mut raw = null_mut();
    // SAFETY: query only this test process's primary token. The typed layouts
    // correspond to the requested token information classes.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            std::process::exit(110000 + GetLastError() as i32)
        }
        let h = OwnedHandle::from_raw_handle(raw);
        if (token(&h, TokenIsAppContainer)[0] as u32) != 1 {
            std::process::exit(71);
        }
        if (token(&h, TokenElevation)[0] as u32) != 0 {
            std::process::exit(72);
        }
        // First DWORD of TOKEN_GROUPS is GroupCount.
        if (token(&h, TokenCapabilities)[0] as u32) != 0 {
            std::process::exit(73);
        }
        if let Some(sid) = expected {
            let b = token(&h, TokenAppContainerSid);
            let ptr = (*(b.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>())).TokenAppContainer;
            if ptr.is_null() || EqualSid(ptr, sid.0) == 0 {
                std::process::exit(74)
            }
        }
        let b = token(&h, TokenIntegrityLevel);
        let label = (*b.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        if label.is_null() || IsValidSid(label) == 0 {
            std::process::exit(75)
        }
        let last = (*GetSidSubAuthorityCount(label)).checked_sub(1).unwrap();
        if *GetSidSubAuthority(label, u32::from(last)) > SECURITY_MANDATORY_LOW_RID as u32 {
            std::process::exit(76)
        }
    }
}

fn launch(sid: &Sid, nonce: &str) {
    let exe = env::current_exe().unwrap();
    assert_eq!(exe.file_name().unwrap(), "Probe.exe");
    let path: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
    let dir: Vec<_> = exe
        .parent()
        .unwrap()
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut args = wide(&format!("\"{}\" --fixture {nonce}", exe.display()));
    // Windows rewrites the standard profile locations during AppContainer
    // creation. Pass only these directory variables, never the full host block.
    let mut block = Vec::new();
    for key in [
        "APPDATA",
        "LOCALAPPDATA",
        "SystemDrive",
        "SystemRoot",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "windir",
    ] {
        if let Some(value) = env::var_os(key) {
            block.extend(format!("{key}=").encode_utf16());
            block.extend(value.encode_wide());
            block.push(0u16);
        }
    }
    block.push(0u16);
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of_val(&si) as u32;
    let mut n = 0;
    // SAFETY: lifetime of attribute storage, SID and immutable one-entry
    // capability structure covers CreateProcessW. No inherited handles.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut n);
        assert!((1..16384).contains(&n));
        let mut attrs = vec![0usize; n.div_ceil(size_of::<usize>())];
        si.lpAttributeList = attrs.as_mut_ptr().cast();
        ok(InitializeProcThreadAttributeList(
            si.lpAttributeList,
            1,
            0,
            &mut n,
        ));
        ok(UpdateProcThreadAttribute(
            si.lpAttributeList,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            from_ref(&caps).cast(),
            size_of_val(&caps),
            null_mut(),
            null(),
        ));
        let created = CreateProcessW(
            path.as_ptr(),
            args.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            block.as_ptr().cast(),
            dir.as_ptr(),
            &si.StartupInfo,
            &mut info,
        );
        let err = std::io::Error::last_os_error();
        DeleteProcThreadAttributeList(si.lpAttributeList);
        assert_ne!(created, 0, "AppContainer start failed: {err}");
        let process = OwnedHandle::from_raw_handle(info.hProcess);
        drop(OwnedHandle::from_raw_handle(info.hThread));
        if WaitForSingleObject(process.as_raw_handle(), 35000) != WAIT_OBJECT_0 {
            TerminateProcess(process.as_raw_handle(), 81);
            WaitForSingleObject(process.as_raw_handle(), 2000);
            panic!("Test container timeout");
        }
        let mut code = 0;
        ok(GetExitCodeProcess(process.as_raw_handle(), &mut code));
        assert_eq!(code, 0, "Controlled fixture failed with code {code:#x}");
    }
    println!(
        "PASS  Verified matching AppContainer SID, low integrity or lower, zero capabilities, non-elevated"
    );
    println!(
        "PASS  Read-only fixture accessible, separate private canary denied, write handle denied"
    );
    println!(
        "PASS  Synthetic Match and Second PC pipelines, private job workers, report round-trip, tamper rejection"
    );
    println!(
        "PASS  In-memory Windows typed fields, exact file associations, driver audit and redaction"
    );
    println!("PASS  Setup green, security red, incomplete log coverage, review and cancellation");
}

fn execute(mode: Mode, window: Window, with_alert: bool) -> Report {
    let timed = mode.timed();
    let file = matches!(mode, Mode::File | Mode::Match) && with_alert;
    let req = Request {
        code: "LAB734".into(),
        permission: true,
        sharing_only_window: true,
        scope: Scope {
            game: Game::Warzone,
            mode,
            window: timed.then_some(window),
            sysmon: timed,
            integrity: mode == Mode::Match,
            defender: timed && with_alert,
            file,
        },
        file: if file {
            Some(
                if mode == Mode::File {
                    "fixture-red.exe"
                } else {
                    "fixture-green.exe"
                }
                .into(),
            )
        } else {
            None
        },
    };
    let job = run::launch(req).unwrap_or_else(|_| std::process::exit(90));
    loop {
        match job.updates.recv_timeout(Duration::from_secs(12)) {
            Ok(Update::Progress { .. }) => {}
            Ok(Update::Finished(Ok(r))) => return r,
            Ok(Update::Finished(Err(_))) => std::process::exit(91),
            Err(_) => std::process::exit(92),
        }
    }
}
fn fixture(sid: &Sid) {
    restricted(Some(sid));
    if fs::read("public.txt").as_deref().ok() != Some(b"MC-TEST".as_slice()) {
        std::process::exit(77)
    }
    let denied = |e: std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    if !fs::File::open("private.txt").is_err_and(denied) {
        std::process::exit(78)
    }
    if !fs::OpenOptions::new()
        .write(true)
        .open("public.txt")
        .is_err_and(denied)
    {
        std::process::exit(79)
    }
    let end = calendar::now() - 2;
    let window = Window {
        end,
        start: end - 1200,
    };
    let game = execute(Mode::Match, window, true);
    let second = execute(Mode::Second, window, true);
    if !matches!(game.items[4].value,Value::Decisions{links,..} if links.compared && links.file_audits==1 && links.file_blocks==0)
    {
        std::process::exit(82);
    }
    if !matches!(game.items[5].value,Value::Defender{labels,drivers,..} if labels==1<<13 && drivers.audits==1 && drivers.blocks==0)
    {
        std::process::exit(83);
    }
    let body = receipt::render(&game).unwrap();
    if body.contains("QA-PRIVATE")
        || body.contains(&"a5".repeat(32))
        || body.contains("4455-6677")
        || !body.contains("between one game start")
    {
        std::process::exit(84);
    }
    if game.outcome() != Outcome::Review || second.outcome() != Outcome::Review {
        std::process::exit(93)
    }
    let Value::Activity(a) = game.items[3].value else {
        std::process::exit(94)
    };
    if (
        a.links.file_starts,
        a.links.file_threads,
        a.links.file_opens,
        a.links.chains,
    ) != (1, 1, 1, 1)
    {
        std::process::exit(95)
    }
    let mut body = receipt::render(&second).unwrap().into_bytes();
    if receipt::pair(&game, &body, calendar::now()) != Ok(second) {
        std::process::exit(96)
    }
    body[3] ^= 1;
    if receipt::pair(&game, &body, calendar::now()).is_ok() {
        std::process::exit(97)
    }
    for (mode, alert, expected) in [
        (Mode::Setup, false, Outcome::Green),
        (Mode::File, true, Outcome::Red),
        (Mode::Match, false, Outcome::Incomplete),
    ] {
        let r = execute(mode, window, alert);
        if r.outcome() != expected || !receipt::valid_report(&r) {
            std::process::exit(98)
        }
    }
    let interrupted = isolate::call("test-only", Duration::from_secs(2), || {
        Err(Issue::Cancelled)
    });
    if interrupted != Err(Issue::Cancelled) {
        std::process::exit(99)
    }
}
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--fixture") {
        // No inherited console or log handles. A failure exposes only its line number.
        std::panic::set_hook(Box::new(|info| {
            std::process::exit(10000 + info.location().map_or(0, |l| l.line()) as i32)
        }));
    }
    assert!(platform::secure_startup());
    if args.len() == 2 {
        let sid = Sid::derive(&args[1]);
        match args[0].as_str() {
            "--sid" => println!("{}", sid.text()),
            "--run" => {
                let _profile = Profile::new(&args[1], &sid);
                launch(&sid, &args[1]);
            }
            "--fixture" => fixture(&sid),
            _ => std::process::exit(60),
        }
    } else {
        restricted(None);
        std::process::exit(isolate::worker_entry(run::evaluate).unwrap_or(61));
    }
}
