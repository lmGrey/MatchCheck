//! Resolve one component at a time relative to held directory handles.
//! NtCreateFile is the documented user-mode call in winternl.h. The Wdk
//! crate namespace only supplies the declarations. Only explicit report saves
//! may use FILE_CREATE. All other opens are strictly read-only.
use super::{Budget, File, Issue, MAX_BYTES, Path};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;
use windows_sys::Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem as nt};
use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*, System::IO::IO_STATUS_BLOCK};

#[derive(Clone, Copy)]
enum Kind {
    Binary,
    Catalog,
    Report,
}

const DRIVE_FIXED: u32 = 3; // GetDriveTypeW, winbase.h
const UNSAFE_ATTRIBUTES: u32 = FILE_ATTRIBUTE_DEVICE
    | FILE_ATTRIBUTE_REPARSE_POINT
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_VIRTUAL
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    | FILE_ATTRIBUTE_PINNED
    | FILE_ATTRIBUTE_UNPINNED;

pub(super) struct Selected {
    pub file: File,
    pub name: Vec<u16>,
    before: Stamp,
    // Preserve the ancestors until Windows finishes checking the same handle.
    _parents: Vec<File>,
}

pub(super) struct Target<'a> {
    parents: Vec<File>,
    name: Vec<u16>,
    leaf: &'a str,
}

impl<'a> Target<'a> {
    pub fn report(path: &'a Path, budget: &Budget) -> Result<Self, Issue> {
        Self::resolve(path, Kind::Report, budget)
    }

    // On success the caller must guard the handle until the write commits.
    pub fn create_report(&self) -> Result<File, Issue> {
        acquire(self.parents.last(), self.leaf, Mode::NewReport)
    }

    pub fn verify_report(&self, file: &File, expected_size: u64) -> Result<(), Issue> {
        validate_handle(file, false)?;
        if stamp(file)?.size != expected_size || final_name(file)? != self.name {
            return Err(Issue::Changed);
        }
        Ok(())
    }

    fn resolve(path: &'a Path, kind: Kind, budget: &Budget) -> Result<Self, Issue> {
        budget.check()?;
        let text = path.to_str().ok_or(Issue::UnsafePath)?;
        let (drive, parts) = validate(text, kind)?;
        let root = open_component(None, &device_root(drive)?, Mode::Directory)?;
        let mut name = final_name(&root)?;
        // SAFETY: name is the NUL-terminated volume GUID root returned by Windows.
        if unsafe { GetDriveTypeW(name.as_ptr()) } != DRIVE_FIXED {
            return Err(Issue::UnsafePath);
        }
        let (leaf, directories) = parts.split_last().ok_or(Issue::UnsafePath)?;
        let mut parents = vec![root];
        for part in directories {
            budget.check()?;
            let dir = open_component(parents.last(), part, Mode::Directory)?;
            parents.push(dir);
        }

        name.pop(); // root terminator
        name.extend(text[3..].encode_utf16());
        name.push(0);
        budget.check()?;
        Ok(Self {
            parents,
            name,
            leaf,
        })
    }
}

impl Selected {
    pub fn open(path: &Path, budget: &Budget) -> Result<Self, Issue> {
        Self::read(
            Target::resolve(path, Kind::Binary, budget)?,
            MAX_BYTES,
            budget,
        )
    }

    /// Only for a metadata catalog returned by Windows' local catalog index.
    pub fn catalog(path: &Path, budget: &Budget) -> Result<Self, Issue> {
        Self::read(
            Target::resolve(path, Kind::Catalog, budget)?,
            MAX_BYTES,
            budget,
        )
    }

    pub fn report(path: &Path, max: u64, budget: &Budget) -> Result<Self, Issue> {
        Self::read(Target::report(path, budget)?, max, budget)
    }

    fn read(target: Target<'_>, max: u64, budget: &Budget) -> Result<Self, Issue> {
        let Target {
            parents,
            name,
            leaf,
        } = target;
        // Validate metadata before requesting data access. Comparing both
        // handles also catches replacement between the two relative opens.
        let meta = open_component(parents.last(), leaf, Mode::Metadata)?;
        let before = stamp(&meta)?;
        if before.size > max {
            return Err(Issue::TooLarge);
        }
        budget.check()?;
        let file = open_component(parents.last(), leaf, Mode::Read)?;
        let selected = Self {
            file,
            name,
            before,
            _parents: parents,
        };
        selected.recheck(budget)?;
        Ok(selected)
    }

    pub fn bytes(&self) -> u64 {
        self.before.size
    }

    pub fn recheck(&self, budget: &Budget) -> Result<(), Issue> {
        budget.check()?;
        if stamp(&self.file)? != self.before || final_name(&self.file)? != self.name {
            return Err(Issue::Changed);
        }
        budget.check()
    }
}

// Inspect the raw spelling. Path::components would remove dot components.
pub(super) fn valid_selection(text: &str, binary: bool) -> bool {
    validate(text, if binary { Kind::Binary } else { Kind::Report }).is_ok()
}

// Check the spelling before opening a handle. Direction overrides and
// isolates can change the displayed order of a filename or its extension.
// Keep ordinary right-to-left letters and combining characters usable.
fn directional_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate(text: &str, kind: Kind) -> Result<(u8, Vec<&str>), Issue> {
    let bytes = text.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || text.encode_utf16().count() > 32_000
    {
        return Err(Issue::UnsafePath);
    }
    let parts: Vec<_> = text[3..].split('\\').collect();
    if parts.len() > 128 {
        return Err(Issue::UnsafePath);
    }
    for part in &parts {
        if part.is_empty()
            || part.ends_with(['.', ' '])
            || part.encode_utf16().count() > 255
            || part
                .chars()
                .any(|c| c.is_control() || directional_control(c) || r#":/<>|"?*"#.contains(c))
        {
            return Err(Issue::UnsafePath);
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) || ["COM", "LPT"].iter().any(|p| {
            stem.strip_prefix(p)
                .is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s))
        }) {
            return Err(Issue::UnsafePath);
        }
    }
    let (stem, ext) = parts
        .last()
        .and_then(|p| p.rsplit_once('.'))
        .ok_or(Issue::UnsafePath)?;
    let permitted = match kind {
        Kind::Catalog => ext.eq_ignore_ascii_case("cat"),
        Kind::Report => ext.eq_ignore_ascii_case("txt"),
        Kind::Binary => ["exe", "dll", "sys"]
            .iter()
            .any(|s| ext.eq_ignore_ascii_case(s)),
    };
    if stem.is_empty() || !permitted {
        return Err(Issue::UnsafePath);
    }
    Ok((bytes[0].to_ascii_uppercase(), parts))
}

// Reject drive aliases and mapped shares before any open. Use the resolved
// device root directly, avoiding a second DOS drive-letter lookup.
fn device_root(drive: u8) -> Result<String, Issue> {
    let letter = [drive as u16, b':' as u16, 0];
    let mut buf = [0u16; 1024];
    // SAFETY: drive string terminated, output measured in UTF-16 units.
    let n = unsafe { QueryDosDeviceW(letter.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return Err(match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::PermissionDenied => Issue::Denied,
            _ => Issue::Unavailable,
        });
    }
    let end = buf.iter().position(|&v| v == 0).ok_or(Issue::UnsafePath)?;
    let target = String::from_utf16(&buf[..end]).map_err(|_| Issue::UnsafePath)?;
    let volume = target
        .strip_prefix(r"\Device\HarddiskVolume")
        .ok_or(Issue::UnsafePath)?;
    if volume.is_empty() || !volume.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Issue::UnsafePath);
    }
    Ok(format!("{target}\\"))
}

#[derive(Clone, Copy)]
enum Mode {
    Directory,
    Metadata,
    Read,
    NewReport,
}

fn open_component(parent: Option<&File>, part: &str, mode: Mode) -> Result<File, Issue> {
    let file = acquire(parent, part, mode)?;
    validate_handle(&file, matches!(mode, Mode::Directory))?;
    Ok(file)
}

fn acquire(parent: Option<&File>, part: &str, mode: Mode) -> Result<File, Issue> {
    let mut buffer: Vec<_> = part.encode_utf16().collect();
    let bytes = u16::try_from(buffer.len() * 2).map_err(|_| Issue::UnsafePath)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buffer.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or(ptr::null_mut(), AsRawHandle::as_raw_handle),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let (access, kind, share) = match mode {
        Mode::Directory => (
            FILE_READ_ATTRIBUTES,
            0, // Check directory attributes after open, retaining no-recall and no-follow flags.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        ),
        Mode::Metadata => (
            FILE_READ_ATTRIBUTES,
            nt::FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ,
        ),
        Mode::Read => (
            FILE_GENERIC_READ,
            nt::FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ,
        ),
        // The exclusive, create-new handle gets DELETE solely for rollback.
        Mode::NewReport => (
            FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
            nt::FILE_NON_DIRECTORY_FILE,
            0,
        ),
    };
    let disposition = match mode {
        Mode::NewReport => nt::FILE_CREATE,
        _ => nt::FILE_OPEN,
    };
    let opts = kind
        | nt::FILE_OPEN_NO_RECALL
        | nt::FILE_OPEN_REPARSE_POINT
        | nt::FILE_SYNCHRONOUS_IO_NONALERT;
    let mut handle = ptr::null_mut();
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: name and the optional parent handle live until the synchronous
    // call returns. Only an explicit new report requests write access and it
    // must fail atomically if the destination already exists.
    let status = unsafe {
        nt::NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attrs,
            &mut ios,
            ptr::null(),
            0,
            share,
            disposition,
            opts,
            ptr::null(),
            0,
        )
    };
    if status < 0 || handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(match status {
            STATUS_ACCESS_DENIED
            | STATUS_SHARING_VIOLATION
            | STATUS_PRIVILEGE_NOT_HELD
            | STATUS_OBJECT_NAME_COLLISION => Issue::Denied,
            STATUS_OBJECT_PATH_NOT_FOUND | STATUS_OBJECT_NAME_NOT_FOUND => Issue::Missing,
            STATUS_REPARSE_POINT_ENCOUNTERED
            | STATUS_REPARSE
            | STATUS_IO_REPARSE_TAG_NOT_HANDLED
            | STATUS_FILE_IS_A_DIRECTORY
            | STATUS_NOT_A_DIRECTORY
            | STATUS_OBJECT_NAME_INVALID => Issue::UnsafePath,
            _ => Issue::Unavailable,
        });
    }
    // SAFETY: take ownership of the newly opened handle exactly once.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn validate_handle(file: &File, directory: bool) -> Result<(), Issue> {
    // SAFETY: the handle remains owned by file throughout this query.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(Issue::UnsafePath);
    }
    let flags = basic(file)?.FileAttributes;
    if flags & UNSAFE_ATTRIBUTES != 0 || (flags & FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
        return Err(Issue::UnsafePath);
    }
    Ok(())
}

fn final_name(file: &File) -> Result<Vec<u16>, Issue> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: buf length is passed in UTF-16 units. Use the opened spelling
    // and stable volume GUID, independent of subsequent drive remappings.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_GUID | FILE_NAME_OPENED,
        )
    } as usize;
    if n == 0 || n >= buf.len() || buf[n] != 0 {
        return Err(Issue::Unavailable);
    }
    buf.truncate(n + 1);
    Ok(buf)
}

#[derive(PartialEq, Eq)]
struct Stamp {
    id: [u8; 16],
    volume: u64,
    size: u64,
    created: i64,
    written: i64,
    changed: i64,
    attributes: u32,
}

fn basic(file: &File) -> Result<FILE_BASIC_INFO, Issue> {
    let mut b = FILE_BASIC_INFO::default();
    // SAFETY: the class matches the size and type of the initialized buffer.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw mut b).cast(),
            size_of_val(&b) as u32,
        )
    } == 0
    {
        return Err(Issue::Unavailable);
    }
    Ok(b)
}

fn stamp(file: &File) -> Result<Stamp, Issue> {
    let b = basic(file)?;
    let mut s = FILE_STANDARD_INFO::default();
    let mut id = FILE_ID_INFO::default();
    // SAFETY: both information classes use their own exact output layouts.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&raw mut s).cast(),
            size_of_val(&s) as u32,
        ) != 0
            && GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&raw mut id).cast(),
                size_of_val(&id) as u32,
            ) != 0
    };
    if !ok {
        return Err(Issue::Unavailable);
    }
    if s.Directory
        || s.DeletePending
        || s.NumberOfLinks != 1
        || s.EndOfFile < 0
        || b.FileAttributes & (UNSAFE_ATTRIBUTES | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(Issue::UnsafePath);
    }
    Ok(Stamp {
        id: id.FileId.Identifier,
        volume: id.VolumeSerialNumber,
        size: s.EndOfFile as u64,
        created: b.CreationTime,
        written: b.LastWriteTime,
        changed: b.ChangeTime,
        attributes: b.FileAttributes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_never_normalizes_unsafe_input_away() {
        for text in [
            r"..\x.dll",
            r"C:x.sys",
            r"C:/x.exe",
            r"C:\.\x.exe",
            r"C:\a\..\x.exe",
            r"C:\test\\x.dll",
            r"C:\bad.\x.dll",
            r"C:\bad \x.dll",
            r"C:\nul.txt\x.dll",
            r"C:\foo:bar.exe",
            r"C:\foo.exe:bar",
            r"C:\CON.exe",
            r"C:\COM³.sys",
            r"\\server\a\b.exe",
            r"\\?\C:\x.exe",
            r"\\.\C:\x.exe",
            "C:\\x\0.dll",
            r"C:\*.exe",
            r"C:\folder\",
            r"C:\a.lnk",
            r"C:\a.cat",
            r"C:\a.txt",
        ] {
            assert_eq!(
                validate(text, Kind::Binary),
                Err(Issue::UnsafePath),
                "{text}"
            );
        }
        for text in [r"C:\x.DLL", r"D:\a.sys", r"e:\folder with spaces\é.exe"] {
            assert!(validate(text, Kind::Binary).is_ok());
        }
        assert!(validate(r"C:\sample.cat", Kind::Catalog).is_ok());
        assert!(validate(r"C:\sample.exe", Kind::Catalog).is_err());
        assert!(validate(r"C:\sample.TXT", Kind::Report).is_ok());
        assert!(validate(r"C:\sample.txt.exe", Kind::Report).is_err());
    }

    #[test]
    fn reject_direction_controls_but_allow_multilingual_paths() {
        for control in ['\u{061c}', '\u{200e}', '\u{200f}']
            .into_iter()
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
        {
            assert!(!valid_selection(&format!("C:\\test{control}.exe"), true));
            assert!(!valid_selection(
                &format!("C:\\{control}test\\r.txt"),
                false
            ));
            assert!(validate(&format!("C:\\test{control}.cat"), Kind::Catalog).is_err());
        }
        assert!(valid_selection(r"C:\اختبار\تقرير.txt", false));
        assert!(valid_selection(r"C:\מסמכים\כלי.exe", true));
        assert!(valid_selection("C:\\re\u{301}sume\u{301}.dll", true));
    }

    #[test]
    fn excluded_attributes_include_offline_and_placeholder_marks() {
        for attr in [
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_UNPINNED,
            FILE_ATTRIBUTE_PINNED,
            FILE_ATTRIBUTE_DEVICE,
        ] {
            assert_ne!(attr & UNSAFE_ATTRIBUTES, 0);
        }
    }
}
