//! Native Windows filter check on an empty, test-only local event file.
//! No real provider names are used to initialize the blank export.
//! https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtexportlog
//! https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtquery
use super::*;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null;
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::core::GUID;

struct Staged(PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("blank.evtx"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn query_file(path: &[u16], xpath: &str) -> Result<Handle, u32> {
    let q: Vec<u16> = xpath.encode_utf16().chain([0]).collect();
    // SAFETY: only the terminated private file path, no channel or remote session.
    let value = unsafe {
        EvtQuery(
            0,
            path.as_ptr(),
            q.as_ptr(),
            EvtQueryFilePath | EvtQueryForwardDirection,
        )
    };
    if value == 0 {
        // SAFETY: immediately read the caller thread's error.
        return Err(unsafe { GetLastError() });
    }
    Ok(Handle(value))
}

fn first(query: &Handle) -> Option<Page> {
    let mut page = Page([0; BATCH]);
    let mut n = 0;
    // SAFETY: live file query and one writable output slot.
    let ok = unsafe { EvtNext(query.0, 1, page.0.as_mut_ptr(), 2000, 0, &mut n) };
    if ok == 0 {
        // SAFETY: immediately read the caller thread's error.
        let error = unsafe { GetLastError() };
        assert_eq!(error, ERROR_NO_MORE_ITEMS, "enumerate private test file");
        return None;
    }
    assert_eq!(n, 1);
    Some(page)
}

#[test]
#[ignore = "optional controlled Windows test, blank file only"]
fn windows_file_queries() {
    let mut guid = GUID::default();
    // SAFETY: output points to an aligned, writable GUID.
    assert_eq!(unsafe { CoCreateGuid(&mut guid) }, 0);
    let nonce = format!(
        "{:08x}-{:04x}-{:04x}-{:016x}",
        guid.data1,
        guid.data2,
        guid.data3,
        u64::from_be_bytes(guid.data4)
    );
    let root = std::env::current_dir()
        .unwrap()
        .join("target")
        .join(format!("private-event-{nonce}"));
    std::fs::create_dir(&root).unwrap();
    let staged = Staged(root);

    let filename = staged.0.join("blank.evtx");
    let path: Vec<u16> = filename.as_os_str().encode_wide().chain([0]).collect();
    // Ask Windows to create its own valid, zero-event file. The test source
    // does not exist and the predicate cannot match. Error tolerance is
    // confined to initialization. All subsequent calls use strict file mode.
    let channel = format!("MatchCheck-Nonexistent-{nonce}");
    let empty: Vec<u16> = format!(
        "<QueryList><Query Id='0' Path='{channel}'>\
        <Select Path='{channel}'>*[System[EventID=1 and EventID=2]]</Select>\
        </Query></QueryList>"
    )
    .encode_utf16()
    .chain([0])
    .collect();
    // SAFETY: the disposable target is terminated and the sole input is a made-up name.
    if unsafe {
        EvtExportLog(
            0,
            null(),
            empty.as_ptr(),
            path.as_ptr(),
            EvtExportLogChannelPath | EvtExportLogTolerateQueryErrors,
        )
    } == 0
    {
        // SAFETY: the last call on this thread failed.
        panic!("Blank file initialization failed {}", unsafe {
            GetLastError()
        });
    }
    assert!(first(&query_file(&path, "*").unwrap()).is_none());
    // A blank input is useful only if the API actually checks the filter.
    assert_eq!(
        query_file(&path, "*[System[EventID=").err(),
        Some(windows_sys::Win32::Foundation::ERROR_EVT_INVALID_QUERY)
    );
    let window = Window {
        start: 1_797_000_000,
        end: 1_797_000_500,
    };
    let channels = [
        Channel::Title(Source::Sysmon),
        Channel::Title(Source::CodeIntegrity),
        Channel::SysmonContext,
        Channel::StartsOnly,
        Channel::DriverRule,
    ]
    .into_iter()
    .chain(crate::catalog::LABELS.chunks(3).map(Channel::Defender));
    let mut checked = 0;
    for source in channels {
        let (_, expression) = scoped_query(source, window).unwrap();
        assert!(
            first(&query_file(&path, &expression).expect("valid Windows XPath")).is_none(),
            "unexpected contents"
        );
        checked += 1;
    }
    assert_eq!(checked, 10);
    let root = staged.0.clone();
    drop(staged);
    assert!(!root.exists(), "temporary file was not removed");
}
