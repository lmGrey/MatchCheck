//! Windows adapters. All calls are local. The caller obtains explicit consent
//! and checks tournament restrictions before starting any observation.
use crate::model::{Budget, Firmware, Issue, Tpm};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{from_mut, null_mut};
use windows_sys::Win32::{
    Foundation::*,
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::{
        Diagnostics::ToolHelp::*,
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        SystemInformation::*,
        SystemServices::VER_NT_WORKSTATION,
        Threading::{GetCurrentProcess, IsWow64Process2, OpenProcessToken},
        TpmBaseServices::*,
    },
};
use windows_sys::core::w;

mod events;
pub use events::defender::{DefenderSummary, gaming_alerts};
pub use events::{Compare, query};
#[cfg(feature = "ui-harness")]
pub(crate) use events::{simulated_alerts, simulated_batch};

// https://learn.microsoft.com/windows/win32/devnotes/rtlgetversion
// The user-mode Ntdll export accepts OSVERSIONINFOEXW when its size is set.
#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(version: *mut OSVERSIONINFOEXW) -> i32;
}

/// Call before UI startup. The linker separately restricts initial imports.
pub fn secure_startup() -> bool {
    // SAFETY: Only changes this process's default loader search path.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}

fn issue(code: u32) -> Issue {
    match code {
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => Issue::Denied,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_EVT_CHANNEL_NOT_FOUND => Issue::Missing,
        ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED => Issue::Unsupported,
        ERROR_TIMEOUT => Issue::TimedOut,
        ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA => Issue::TooLarge,
        ERROR_CANCELLED | ERROR_OPERATION_ABORTED => Issue::Cancelled,
        ERROR_EVT_QUERY_RESULT_STALE => Issue::Changed,
        ERROR_INVALID_DATA | ERROR_DATATYPE_MISMATCH => Issue::Malformed,
        _ => Issue::Failed,
    }
}

fn last_issue() -> Issue {
    // SAFETY: reads only this thread's last Win32 error immediately after failure.
    issue(unsafe { GetLastError() })
}

pub fn standard_user() -> Result<bool, Issue> {
    let mut os = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    let (mut process, mut native) = (0, 0);
    // SAFETY: the version and architecture outputs are live, correctly sized.
    // GetCurrentProcess is the pseudo-handle for this application only.
    if unsafe { RtlGetVersion(&mut os) } != 0
        || unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == 0
    {
        return Err(Issue::Unavailable);
    }
    if os.dwMajorVersion != 10
        || os.dwMinorVersion != 0
        || os.dwBuildNumber < 22000
        || os.wProductType as u32 != VER_NT_WORKSTATION
        || native != IMAGE_FILE_MACHINE_AMD64
        || process != IMAGE_FILE_MACHINE_UNKNOWN
    {
        return Err(Issue::Unsupported);
    }
    let mut handle = null_mut();
    // SAFETY: request query rights to our own token only. Successful call
    // transfers a fresh handle that must be closed using CloseHandle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(last_issue());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut info = TOKEN_ELEVATION::default();
    let mut len = 0;
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: the owned handle and output storage live across the call.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            from_mut(&mut info).cast(),
            size,
            &mut len,
        )
    } == 0
    {
        return Err(last_issue());
    }
    if len != size {
        return Err(Issue::Malformed);
    }
    Ok(info.TokenIsElevated == 0)
}

fn valid_names(names: &[&str]) -> bool {
    !names.is_empty()
        && names.len() <= 32
        && names.iter().all(|name| {
            (5..=255).contains(&name.len())
                && name.to_ascii_lowercase().ends_with(".exe")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
                && !name.starts_with([' ', '.'])
        })
}

// Match only an entire reviewed ASCII filename. No case-folding lookalikes,
// substrings, display titles, process handles or retained process lists.
fn matches_name(name: &[u16], names: &[&str]) -> bool {
    names.iter().any(|n| {
        n.len() == name.len()
            && name
                .iter()
                .zip(n.bytes())
                .all(|(&unit, b)| unit <= 127 && (unit as u8).eq_ignore_ascii_case(&b))
    })
}

pub fn game_running(names: &[&str], budget: &Budget) -> Result<bool, Issue> {
    budget.check()?;
    if !valid_names(names) {
        return Err(Issue::Unsupported);
    }
    // SAFETY: process-list snapshot only. No modules, threads, or heaps.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(last_issue());
    }
    // SAFETY: CreateToolhelp32Snapshot returned a live, owned CloseHandle handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: the snapshot and correctly sized entry live throughout enumeration.
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return Err(last_issue());
    }
    loop {
        budget.check()?;
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .ok_or(Issue::Malformed)?;
        if matches_name(&entry.szExeFile[..end], names) {
            return Ok(true);
        }
        // SAFETY: as for Process32FirstW. Each unrelated entry is overwritten.
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            let code = unsafe { GetLastError() };
            return if code == ERROR_NO_MORE_FILES {
                Ok(false)
            } else {
                Err(issue(code))
            };
        }
    }
}

pub fn firmware() -> Result<Firmware, Issue> {
    let mut ty = FirmwareTypeUnknown;
    // SAFETY: ty is writable for the duration of the call.
    if unsafe { GetFirmwareType(&mut ty) } == 0 {
        return Err(last_issue());
    }
    if ty == FirmwareTypeUefi {
        Ok(Firmware::Uefi)
    } else if ty == FirmwareTypeBios {
        Ok(Firmware::Bios)
    } else {
        Err(Issue::Unavailable)
    }
}

fn decode_tpm(status: u32, version: u32) -> Result<Tpm, Issue> {
    match status {
        TBS_SUCCESS => match version {
            TPM_VERSION_20 => Ok(Tpm::V2),
            TPM_VERSION_12 => Ok(Tpm::V1),
            _ => Err(Issue::Unavailable),
        },
        v if v == TBS_E_TPM_NOT_FOUND as u32 => Ok(Tpm::Absent),
        v if v == TBS_E_ACCESS_DENIED as u32 => Err(Issue::Denied),
        _ => Err(Issue::Unavailable),
    }
}

/// Version reported by TPM Base Services only. Absence means no compatible
/// TPM was visible to TBS. No enrollment, initialization, or key access.
pub fn tpm() -> Result<Tpm, Issue> {
    let mut info = TPM_DEVICE_INFO::default();
    // SAFETY: info is the 4-DWORD TBS output structure of the provided size.
    let status = unsafe {
        Tbsi_GetDeviceInfo(
            size_of::<TPM_DEVICE_INFO>() as u32,
            from_mut(&mut info).cast(),
        )
    };
    decode_tpm(status, info.tpmVersion)
}

/// A local Windows-reported flag, never attestation or a firmware query.
/// https://learn.microsoft.com/windows-hardware/test/hlk/testref/b0ea1e01-f036-4a87-9b8d-bae338e56086
pub fn secure_boot() -> Result<bool, Issue> {
    let mut value: u32 = 0;
    let mut len = size_of::<u32>() as u32;
    // SAFETY: fixed key and value literals. RegGetValueW checks the type and
    // writes at most the supplied DWORD. Do not interpret a failed read as off.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"),
            w!("UEFISecureBootEnabled"),
            RRF_RT_REG_DWORD,
            null_mut(),
            from_mut(&mut value).cast(),
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(issue(rc));
    }
    if len != 4 || value > 1 {
        return Err(Issue::Malformed);
    }
    Ok(value == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_reviewed_basenames() {
        let names = ["example-game.exe"];
        assert!(valid_names(&names));
        for name in [
            "not-example-game.exe",
            "example-game.exe.bak",
            "example-game.ｅxe",
            "c:\\example-game.exe",
            "example-game.exe\0",
        ] {
            assert!(!matches_name(
                &name.encode_utf16().collect::<Vec<_>>(),
                &names
            ));
        }
        assert!(matches_name(
            &"ExAMPLE-GAME.EXE".encode_utf16().collect::<Vec<_>>(),
            &names
        ));
        for n in ["", "game", "*.exe", "C:\\app.exe", " .exe", "x.exe\0"] {
            assert!(!valid_names(&[n]));
        }
        assert!(!valid_names(&[]));
    }

    #[test]
    fn tpm_errors_are_distinct_from_absence() {
        assert_eq!(
            decode_tpm(TBS_E_ACCESS_DENIED as u32, TPM_VERSION_20),
            Err(Issue::Denied)
        );
        assert_eq!(
            decode_tpm(TBS_E_SERVICE_DISABLED as u32, 0),
            Err(Issue::Unavailable)
        );
        assert_eq!(decode_tpm(TBS_E_TPM_NOT_FOUND as u32, 0), Ok(Tpm::Absent));
        assert_eq!(
            decode_tpm(TBS_SUCCESS, TPM_VERSION_UNKNOWN),
            Err(Issue::Unavailable)
        );
        assert_eq!(decode_tpm(TBS_SUCCESS, TPM_VERSION_20), Ok(Tpm::V2));
    }
}
