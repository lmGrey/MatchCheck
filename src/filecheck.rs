//! One player-selected, local Windows binary. No discovery or execution.
//! Explicit report I/O is separate from the read-only inspection path.
//! The byte ceiling applies to the selected file and SHA-256 input. Windows can
//! reread the same file for Authenticode. The caller runs this in a time-limited
//! worker since an in-progress synchronous Windows call cannot poll the budget.
use crate::model::{Budget, FileEvidence, Issue, MAX_BYTES};
use std::{fs::File, io::Read, path::Path, ptr};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHashData,
};

mod local;
pub mod report_io;
#[cfg(test)]
mod tests;
mod trust;

/// Syntax-only check. Never resolves, reads or enumerates a path.
pub fn valid_selection(text: &str, binary: bool) -> bool {
    text.len() <= 3000 && local::valid_selection(text, binary)
}

/// The caller obtains the path only after separate, explicit file-selection consent.
pub fn inspect(path: &Path, budget: &Budget) -> Result<FileEvidence, Issue> {
    budget.check()?;
    let mut selected = local::Selected::open(path, budget)?;
    let bytes = selected.bytes();
    let sha256 = digest(&mut selected.file, bytes, budget)?;
    selected.recheck(budget)?;
    let signature = trust::verify(&mut selected, budget)?;
    selected.recheck(budget)?;
    Ok(FileEvidence {
        bytes,
        sha256,
        signature,
    })
}

struct Hash(BCRYPT_HASH_HANDLE);

impl Drop for Hash {
    fn drop(&mut self) {
        // SAFETY: this uniquely owns the successful BCryptCreateHash result.
        unsafe { BCryptDestroyHash(self.0) };
    }
}

fn digest(file: &mut File, bytes: u64, budget: &Budget) -> Result<[u8; 32], Issue> {
    if bytes > MAX_BYTES {
        return Err(Issue::TooLarge);
    }
    budget.check()?;
    let mut handle = ptr::null_mut();
    // SAFETY: CNG allocates the hash object. SHA-256 is an OS pseudo-handle
    // (Windows 10+), with no key or algorithm-provider lifetime to manage.
    let status = unsafe {
        BCryptCreateHash(
            BCRYPT_SHA256_ALG_HANDLE,
            &mut handle,
            ptr::null_mut(),
            0,
            ptr::null(),
            0,
            0,
        )
    };
    if status < 0 || handle.is_null() {
        return Err(Issue::Unavailable);
    }
    let hash = Hash(handle);
    let mut remaining = bytes;
    let mut block = vec![0u8; 128 * 1024];
    while remaining != 0 {
        budget.check()?;
        let requested = remaining.min(block.len() as u64) as usize;
        let n = file
            .read(&mut block[..requested])
            .map_err(|_| Issue::Failed)?;
        if n == 0 {
            return Err(Issue::Changed);
        }
        // SAFETY: the first n bytes were just read, n is at most 128 KiB.
        if unsafe { BCryptHashData(hash.0, block.as_ptr(), n as u32, 0) } < 0 {
            return Err(Issue::Failed);
        }
        remaining -= n as u64;
    }
    budget.check()?;
    let mut output = [0u8; 32];
    // SAFETY: output holds the fixed-size SHA-256 digest.
    if unsafe { BCryptFinishHash(hash.0, output.as_mut_ptr(), output.len() as u32, 0) } < 0 {
        return Err(Issue::Failed);
    }
    Ok(output)
}
