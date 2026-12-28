//! Only for local .txt reports explicitly selected in a confirmed dialog.
//! The caller validates the report format and presents the exact export first.
//! A new report inherits normal permissions from the player's chosen folder.
use super::{
    Budget, File, Issue, Path,
    local::{Selected, Target},
};
use std::{
    io::{ErrorKind, Read, Write},
    os::windows::io::AsRawHandle,
    time::Duration,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
};

const LIMIT: usize = crate::receipt::MAX_REPORT;
const LIMIT_TIME: Duration = Duration::from_secs(5);

pub fn load(path: &Path) -> Result<Vec<u8>, Issue> {
    let budget = Budget::new(LIMIT_TIME);
    let mut selected = Selected::report(path, LIMIT as u64, &budget)?;
    if selected.bytes() == 0 {
        return Err(Issue::Malformed);
    }
    let mut data = vec![0; selected.bytes() as usize];
    selected
        .file
        .read_exact(&mut data)
        .map_err(|err| match err.kind() {
            ErrorKind::UnexpectedEof => Issue::Changed,
            _ => Issue::Failed,
        })?;
    selected.recheck(&budget)?;
    Ok(data)
}

pub fn save(path: &Path, bytes: &[u8]) -> Result<(), Issue> {
    if bytes.is_empty() {
        return Err(Issue::Malformed);
    }
    if bytes.len() > LIMIT {
        return Err(Issue::TooLarge);
    }
    let budget = Budget::new(LIMIT_TIME);
    let target = Target::report(path, &budget)?;
    let mut pending = Pending::create(&target)?;
    budget.check()?;
    pending.file.write_all(bytes).map_err(|_| Issue::Failed)?;
    pending.file.sync_all().map_err(|_| Issue::Failed)?;
    target.verify_report(&pending.file, bytes.len() as u64)?;
    budget.check()?;
    pending.committed = true;
    Ok(())
}

struct Pending {
    file: File,
    committed: bool,
}

impl Pending {
    fn create(target: &Target<'_>) -> Result<Self, Issue> {
        let guard = Self {
            file: target.create_report()?,
            committed: false,
        };
        target.verify_report(&guard.file, 0)?;
        Ok(guard)
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Roll back only via the exclusive handle we just created. If the OS
        // denies cleanup there is deliberately no second attempt by pathname.
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: correct information class, exact structure size, live handle.
        unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Folder(PathBuf);
    impl Folder {
        fn new(case: &str) -> Self {
            let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
            fs::create_dir_all(&target).unwrap();
            let dir = target.join(format!("reports-{}-{case}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> PathBuf {
            self.0.join("Player report.TXT")
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.path());
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn rejects_invalid_sizes_and_paths_before_any_open() {
        let invalid = Path::new("");
        assert_eq!(save(invalid, &[]), Err(Issue::Malformed));
        assert_eq!(save(invalid, &[0; LIMIT + 1]), Err(Issue::TooLarge));
        for example in [
            r"report.txt",
            r"\\server\a\b.txt",
            r"\\?\C:\a.txt",
            r"C:\x\..\report.txt",
            r"C:\Report.txt:hidden.txt",
            r"C:\nul.txt",
            r"C:\x.dll",
            r"C:\x.exe",
        ] {
            assert_eq!(save(Path::new(example), b"fixture"), Err(Issue::UnsafePath));
            assert_eq!(load(Path::new(example)), Err(Issue::UnsafePath));
        }
    }

    #[test]
    #[ignore = "Needs Windows drive-name resolution on a local non-virtualized target folder"]
    fn exact_report_bounds_and_no_overwrite() {
        let dir = Folder::new("bounds");
        let path = dir.path();
        for bytes in [&b"x"[..], &[b'!'; LIMIT][..]] {
            save(&path, bytes).unwrap();
            assert_eq!(save(&path, b"replacement"), Err(Issue::Denied));
            assert_eq!(load(&path).unwrap(), bytes);
            fs::remove_file(&path).unwrap();
        }
        File::create_new(&path).unwrap();
        assert_eq!(load(&path), Err(Issue::Malformed));
        fs::remove_file(&path).unwrap();
        File::create_new(&path)
            .unwrap()
            .write_all(&[0; LIMIT + 1])
            .unwrap();
        assert_eq!(load(&path), Err(Issue::TooLarge));
    }

    #[test]
    #[ignore = "Needs Windows drive-name resolution on a local non-virtualized target folder"]
    fn rollback_removes_only_the_new_file_by_its_handle() {
        let dir = Folder::new("rollback");
        let path = dir.path();
        {
            let target = Target::report(&path, &Budget::new(LIMIT_TIME)).unwrap();
            let mut pending = Pending::create(&target).unwrap();
            pending.file.write_all(b"partial").unwrap();
            // Any error path leaves committed false.
        }
        assert!(!path.try_exists().unwrap());
        save(&path, b"complete").unwrap();
        assert_eq!(load(&path).unwrap(), b"complete");
    }

    #[test]
    #[ignore = "Needs Windows drive-name resolution and permission to create a fixture hard link"]
    fn report_import_rejects_multiple_links() {
        let dir = Folder::new("links");
        let path = dir.path();
        let other = dir.0.join("alias.txt");
        save(&path, b"fixture").unwrap();
        fs::hard_link(&path, &other).unwrap();
        let result = load(&other);
        fs::remove_file(&other).unwrap();
        assert_eq!(result, Err(Issue::UnsafePath));
    }
}
