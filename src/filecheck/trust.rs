//! Local trust context only. Results describe the Windows policy/cache at
//! inspection time, never a judgment of safety, intent, or use during play.
use super::{Budget, Issue, Path, local::Selected};
use crate::model::Signature;
use std::{io::Seek, os::windows::io::AsRawHandle, ptr};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Cryptography::{BCRYPT_SHA256_ALGORITHM, Catalog::*},
        WinTrust::*,
    },
};

const OFFLINE_FLAGS: u32 =
    WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4;

// SAFETY: caller must keep the active union member and all referenced fields
// valid for this call, with the correct choice discriminator.
unsafe fn verify_subject(choice: u32, subject: WINTRUST_DATA_0) -> i32 {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_IGNORE,
        dwProvFlags: OFFLINE_FLAGS,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: fully initialized data, no persistent state requested.
    unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast()) }
}

pub(super) fn verify(file: &mut Selected, budget: &Budget) -> Result<Signature, Issue> {
    budget.check()?;
    file.file.rewind().map_err(|_| Issue::Failed)?;
    let mut data = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: file.name.as_ptr(),
        hFile: file.file.as_raw_handle(),
        ..Default::default()
    };
    // SAFETY: FILE_INFO, checked local name, and locked read handle all live.
    let (status, reason) = unsafe {
        SetLastError(ERROR_SUCCESS);
        let code = verify_subject(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut data });
        (code, GetLastError())
    };
    budget.check()?;
    if status == TRUST_E_NOSIGNATURE {
        // Catalog failure must not discard an otherwise successful file hash.
        let result = catalog(file, budget).unwrap_or(Signature::UnknownOffline);
        budget.check()?;
        Ok(no_embedded(reason, result))
    } else {
        Ok(embedded_status(status))
    }
}

fn no_embedded(reason: u32, catalog: Signature) -> Signature {
    // Even TRUST_E_NOSIGNATURE may mask an inability to read the signature.
    // Preserve a valid catalog. Do not promote ambiguity to a finding.
    if catalog == Signature::Unsigned && reason != TRUST_E_NOSIGNATURE as u32 {
        Signature::UnknownOffline
    } else {
        catalog
    }
}

fn embedded_status(status: i32) -> Signature {
    match status {
        0 => Signature::Embedded,
        TRUST_E_BAD_DIGEST | TRUST_E_CERT_SIGNATURE | TRUST_E_MALFORMED_SIGNATURE => {
            Signature::Invalid
        }
        TRUST_E_EXPLICIT_DISTRUST
        | CERT_E_REVOKED
        | CRYPT_E_REVOKED
        | CERT_E_UNTRUSTEDCA
        | CERT_E_UNTRUSTEDROOT
        | CERT_E_EXPIRED
        | CERT_E_WRONG_USAGE => Signature::Untrusted,
        // Includes missing intermediates, offline revocation and unavailable SIPs.
        _ => Signature::UnknownOffline,
    }
}

struct Admin(isize);
impl Drop for Admin {
    fn drop(&mut self) {
        // SAFETY: owns the successfully acquired catalog admin context.
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}
struct Entry<'a>(&'a Admin, isize);
impl Drop for Entry<'_> {
    fn drop(&mut self) {
        // SAFETY: the borrowed admin outlives its sole returned catalog context.
        unsafe { CryptCATAdminReleaseCatalogContext(self.0.0, self.1, 0) };
    }
}

/// Bounded fallback for the first local SHA-256 catalog. This is not exhaustive
/// across other catalog algorithms, duplicate entries or secondary signatures.
fn catalog(file: &mut Selected, budget: &Budget) -> Result<Signature, Issue> {
    let mut context = 0;
    // SAFETY: default system catalog subsystem, OS SHA-256 algorithm name.
    if unsafe {
        CryptCATAdminAcquireContext2(
            &mut context,
            ptr::null(),
            BCRYPT_SHA256_ALGORITHM,
            ptr::null(),
            0,
        )
    } == 0
    {
        return Err(Issue::Unavailable);
    }
    let admin = Admin(context);
    budget.check()?;
    file.file.rewind().map_err(|_| Issue::Failed)?;
    // Catalog member hashes and the whole-file SHA-256 have different semantics.
    let mut hash = [0u8; 32];
    let mut count = hash.len() as u32;
    // SAFETY: handle is open, hash has count writable bytes, no data retained.
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            file.file.as_raw_handle(),
            &mut count,
            hash.as_mut_ptr(),
            0,
        )
    } == 0
        || count != hash.len() as u32
    {
        return Err(Issue::Unavailable);
    }
    budget.check()?;
    // Clear any stale last error so it cannot masquerade as "not found".
    // SAFETY: this changes only the calling thread's last-error value.
    unsafe { SetLastError(ERROR_SUCCESS) };
    // SAFETY: first match only, using the above verified length.
    let first = unsafe {
        CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), count, 0, ptr::null_mut())
    };
    if first == 0 {
        // SAFETY: read thread-local error immediately after the failed lookup.
        return Ok(match unsafe { GetLastError() } {
            ERROR_NOT_FOUND | ERROR_NO_MORE_ITEMS => Signature::Unsigned,
            _ => Signature::UnknownOffline,
        });
    }
    let entry = Entry(&admin, first);
    let mut info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: the owned catalog entry and output structure live across the call.
    if unsafe { CryptCATCatalogInfoFromContext(entry.1, &mut info, 0) } == 0 {
        return Err(Issue::Unavailable);
    }
    let end = info
        .wszCatalogFile
        .iter()
        .position(|&ch| ch == 0)
        .ok_or(Issue::Malformed)?;
    let path = String::from_utf16(&info.wszCatalogFile[..end]).map_err(|_| Issue::Malformed)?;
    let cat = Selected::catalog(Path::new(&path), budget)?;
    let mut tag = [0u16; 65];
    const HEX: &[u8] = b"0123456789ABCDEF";
    for (pair, &b) in tag.as_chunks_mut::<2>().0.iter_mut().zip(&hash) {
        pair[0] = HEX[(b >> 4) as usize] as u16;
        pair[1] = HEX[(b & 15) as usize] as u16;
    }
    file.file.rewind().map_err(|_| Issue::Failed)?;
    let mut member = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: cat.name.as_ptr(),
        pcwszMemberFilePath: file.name.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        hMemberFile: file.file.as_raw_handle(),
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: count,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    budget.check()?;
    // SAFETY: CATALOG_INFO, both names, locked handles, tag, hash and admin live.
    let status = unsafe {
        verify_subject(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut member,
            },
        )
    };
    cat.recheck(budget)?;
    // A failed catalog check is not evidence of a damaged embedded signature.
    Ok(if status == 0 {
        Signature::Catalog
    } else {
        Signature::UnknownOffline
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_is_cache_only_and_indeterminate_results_stay_indeterminate() {
        assert_eq!(
            no_embedded(ERROR_ACCESS_DENIED, Signature::Unsigned),
            Signature::UnknownOffline
        );
        assert_eq!(
            no_embedded(ERROR_SUCCESS, Signature::Unsigned),
            Signature::UnknownOffline
        );
        assert_eq!(
            no_embedded(TRUST_E_NOSIGNATURE as u32, Signature::Unsigned),
            Signature::Unsigned
        );
        assert_eq!(
            no_embedded(ERROR_ACCESS_DENIED, Signature::Catalog),
            Signature::Catalog
        );
        assert_ne!(OFFLINE_FLAGS & WTD_CACHE_ONLY_URL_RETRIEVAL, 0);
        assert_ne!(OFFLINE_FLAGS & WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, 0);
        assert_eq!(embedded_status(0), Signature::Embedded);
        assert_eq!(embedded_status(TRUST_E_BAD_DIGEST), Signature::Invalid);
        assert_eq!(
            embedded_status(TRUST_E_EXPLICIT_DISTRUST),
            Signature::Untrusted
        );
        for value in [
            1,
            CRYPT_E_REVOCATION_OFFLINE,
            CERT_E_REVOCATION_FAILURE,
            CERT_E_CHAINING,
            CRYPT_E_NO_REVOCATION_CHECK,
            TRUST_E_SUBJECT_FORM_UNKNOWN,
        ] {
            assert_eq!(embedded_status(value), Signature::UnknownOffline);
        }
    }
}
