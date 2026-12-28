//! Narrow read-only decoder for EvtRenderEventValues. Never dereference a
//! pointer from a rendered field until its range is established in this buffer.
use super::{Handle, last_issue};
use crate::model::Issue;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::core::GUID;

const BYTE_LIMIT: usize = 64 * 1024;
const _: () = assert!(align_of::<u64>() >= align_of::<EVT_VARIANT>());

pub(super) struct Buffer(
    Box<[u64]>,
    #[cfg(any(test, feature = "ui-harness"))] std::collections::VecDeque<Vec<Cell>>,
);

/// Inert stand-ins for the typed values returned by EvtRender. Compiled out
/// of every normal binary. Zero is never accepted as a native event handle.
#[cfg(any(test, feature = "ui-harness"))]
pub(super) enum Cell {
    Missing,
    Number(u64),
    Time(i64),
    Guid(u128),
    Text(String),
    Flat([u8; 32]),
}
#[cfg(any(test, feature = "ui-harness"))]
impl Buffer {
    pub(super) fn push(&mut self, row: Vec<Cell>) {
        self.1.push_back(row)
    }
    fn simulated(&mut self, expected: usize) -> Result<Row<'_>, Issue> {
        let row = self.1.pop_front().ok_or(Issue::Missing)?;
        if row.len() != expected || expected > 16 {
            return Err(Issue::Malformed);
        }
        self.0.fill(0);
        let mut offset = expected * size_of::<EVT_VARIANT>();
        let base = self.0.as_mut_ptr().cast::<u8>();
        for (i, v) in row.into_iter().enumerate() {
            // SAFETY: the variant array is bounded to 16 aligned entries.
            // All pointer targets follow the array within this same buffer.
            // Unaligned GUID writes reflect the real supported layout.
            let (kind, bits) = unsafe {
                match v {
                    Cell::Missing => (EvtVarTypeNull, EVT_VARIANT_0 { UInt64Val: 0 }),
                    Cell::Number(n) => (EvtVarTypeUInt64, EVT_VARIANT_0 { UInt64Val: n }),
                    Cell::Time(t) => {
                        let s = t
                            .checked_add(11_644_473_600)
                            .and_then(|x| u64::try_from(x).ok())
                            .and_then(|x| x.checked_mul(10_000_000))
                            .ok_or(Issue::Malformed)?;
                        (EvtVarTypeFileTime, EVT_VARIANT_0 { FileTimeVal: s })
                    }
                    Cell::Guid(id) => {
                        if offset + 16 > BYTE_LIMIT {
                            return Err(Issue::TooLarge);
                        }
                        let p = base.add(offset).cast::<GUID>();
                        p.write_unaligned(GUID::from_u128(id));
                        offset += 16;
                        (EvtVarTypeGuid, EVT_VARIANT_0 { GuidVal: p })
                    }
                    Cell::Flat(bytes) => {
                        if offset + 32 > BYTE_LIMIT {
                            return Err(Issue::TooLarge);
                        }
                        let p = base.add(offset);
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, 32);
                        offset += 32;
                        (EvtVarTypeBinary, EVT_VARIANT_0 { BinaryVal: p })
                    }
                    Cell::Text(s) => {
                        let bytes = s.encode_utf16().chain([0]).collect::<Vec<_>>();
                        let len = std::mem::size_of_val(&bytes[..]);
                        if len > BYTE_LIMIT - offset {
                            return Err(Issue::TooLarge);
                        }
                        let p = base.add(offset).cast::<u16>();
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
                        offset += len;
                        (EvtVarTypeString, EVT_VARIANT_0 { StringVal: p })
                    }
                }
            };
            unsafe {
                base.cast::<EVT_VARIANT>().add(i).write(EVT_VARIANT {
                    Anonymous: bits,
                    Count: if kind == EvtVarTypeBinary { 32 } else { 0 },
                    Type: kind as u32,
                })
            }
        }
        self.view(offset, expected)
    }
}
impl Buffer {
    pub(super) fn new() -> Self {
        Self(
            vec![0; BYTE_LIMIT / 8].into_boxed_slice(),
            #[cfg(any(test, feature = "ui-harness"))]
            Default::default(),
        )
    }

    pub(super) fn render(
        &mut self,
        context: &Handle,
        record: EVT_HANDLE,
        expected: usize,
    ) -> Result<Row<'_>, Issue> {
        #[cfg(any(test, feature = "ui-harness"))]
        if record == 0 {
            return self.simulated(expected);
        }
        let (mut used, mut count) = (0, 0);
        // SAFETY: aligned storage, fixed advertised length, live event and
        // context handles. No resizing or aliasing while Row borrows the bytes.
        if unsafe {
            EvtRender(
                context.0,
                record,
                EvtRenderEventValues,
                BYTE_LIMIT as u32,
                self.0.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        } == 0
        {
            return Err(last_issue());
        }
        if count as usize != expected {
            return Err(Issue::Malformed);
        }
        self.view(used as usize, expected)
    }

    fn view(&self, used: usize, count: usize) -> Result<Row<'_>, Issue> {
        if used > BYTE_LIMIT || count > used / size_of::<EVT_VARIANT>() {
            return Err(Issue::Malformed);
        }
        // SAFETY: the allocated u64 array is aligned, initialized, and bounded
        // above. The Windows union consists only of numeric and raw pointer fields.
        let values = unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), count) };
        let bytes = unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), used) };
        Ok(Row { values, bytes })
    }
}

pub(super) struct Row<'a> {
    values: &'a [EVT_VARIANT],
    bytes: &'a [u8],
}

impl Row<'_> {
    fn field(&self, index: usize) -> Result<&EVT_VARIANT, Issue> {
        self.values.get(index).ok_or(Issue::Malformed)
    }

    fn tail<T>(&self, ptr: *const T) -> Result<&[u8], Issue> {
        let offset = ptr
            .addr()
            .checked_sub(self.bytes.as_ptr().addr())
            .ok_or(Issue::Malformed)?;
        if offset < std::mem::size_of_val(self.values) {
            return Err(Issue::Malformed);
        }
        self.bytes.get(offset..).ok_or(Issue::Malformed)
    }

    #[allow(non_upper_case_globals)]
    pub(super) fn number(&self, index: usize) -> Result<u64, Issue> {
        let v = self.field(index)?;
        // SAFETY: read only the scalar selected by the entire type tag.
        unsafe {
            match v.Type as i32 {
                EvtVarTypeByte => Ok(v.Anonymous.ByteVal as u64),
                EvtVarTypeUInt16 => Ok(v.Anonymous.UInt16Val as u64),
                EvtVarTypeUInt32 => Ok(v.Anonymous.UInt32Val as u64),
                EvtVarTypeUInt64 => Ok(v.Anonymous.UInt64Val),
                _ => Err(Issue::Malformed),
            }
        }
    }

    /// Only the explicitly named SHA256 Flat Hash field. Generic signing
    /// hashes, strings and untyped byte arrays cannot enter this comparison.
    pub(super) fn flat_sha256(&self, index: usize) -> Result<Option<[u8; 32]>, Issue> {
        let v = self.field(index)?;
        if v.Type == EvtVarTypeNull as u32 {
            return Ok(None);
        }
        if v.Type != EvtVarTypeBinary as u32 {
            return Err(Issue::Malformed);
        }
        if v.Count == 0 {
            return Ok(None);
        }
        if v.Count != 32 {
            return Err(Issue::Malformed);
        }
        // SAFETY: only the Binary arm is active. Verify the full range before
        // copying bytes from our buffer, never dereferencing an external pointer.
        let raw = self.tail(unsafe { v.Anonymous.BinaryVal })?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(raw.get(..32).ok_or(Issue::Malformed)?);
        Ok((bytes != [0; 32]).then_some(bytes))
    }
    pub(super) fn timestamp(&self, index: usize) -> Result<u64, Issue> {
        let v = self.field(index)?;
        if v.Type != EvtVarTypeFileTime as u32 {
            return Err(Issue::Malformed);
        }
        // SAFETY: scalar FILETIME tag checked above.
        Ok(unsafe { v.Anonymous.FileTimeVal })
    }

    pub(super) fn seconds(&self, index: usize) -> Result<i64, Issue> {
        Ok(unix_seconds(self.timestamp(index)?))
    }

    pub(super) fn string(&self, index: usize) -> Result<Option<&[u16]>, Issue> {
        let v = self.field(index)?;
        if v.Type == EvtVarTypeNull as u32 {
            return Ok(None);
        }
        if v.Type != EvtVarTypeString as u32 {
            return Err(Issue::Malformed);
        }
        // SAFETY: read pointer bits under the corresponding tag. tail validates
        // bounds and re-bases the slice onto our own initialized allocation.
        let tail = self.tail(unsafe { v.Anonymous.StringVal })?;
        let ptr = tail.as_ptr().cast::<u16>();
        if !ptr.is_aligned() {
            return Err(Issue::Malformed);
        }
        let units = unsafe { std::slice::from_raw_parts(ptr, tail.len() / 2) };
        let len = units.iter().position(|&c| c == 0).ok_or(Issue::Malformed)?;
        Ok(Some(&units[..len]))
    }

    pub(super) fn guid(&self, index: usize) -> Result<Option<u128>, Issue> {
        let v = self.field(index)?;
        if v.Type == EvtVarTypeGuid as u32 {
            // SAFETY: the type is Guid, and the entire GUID must lie in the
            // owned result buffer. The event API may return unaligned values.
            let data = self.tail(unsafe { v.Anonymous.GuidVal })?;
            if data.len() < size_of::<GUID>() {
                return Err(Issue::Malformed);
            }
            let g = unsafe { data.as_ptr().cast::<GUID>().read_unaligned() };
            let id = (g.data1 as u128) << 96
                | (g.data2 as u128) << 80
                | (g.data3 as u128) << 64
                | u64::from_be_bytes(g.data4) as u128;
            return Ok((id != 0).then_some(id));
        }
        match self.string(index)? {
            None => Ok(None),
            Some(units) => guid_text(units),
        }
    }

    pub(super) fn unique_guid(&self, a: usize, b: usize) -> Result<Option<u128>, Issue> {
        match (self.guid(a)?, self.guid(b)?) {
            (Some(x), Some(y)) if x != y => Err(Issue::Malformed),
            (x, y) => Ok(x.or(y)),
        }
    }
}

pub(super) fn unix_seconds(ticks: u64) -> i64 {
    (ticks / 10_000_000) as i64 - 11_644_473_600
}

fn guid_text(units: &[u16]) -> Result<Option<u128>, Issue> {
    let units = match units {
        [123, body @ .., 125] => body,
        _ => units,
    };
    if units.len() != 36 {
        return Err(Issue::Malformed);
    }
    let mut id = 0_u128;
    for (i, &c) in units.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != 45 {
                return Err(Issue::Malformed);
            }
        } else {
            let digit = char::from_u32(c as u32)
                .and_then(|v| v.to_digit(16))
                .ok_or(Issue::Malformed)?;
            id = (id << 4) | digit as u128;
        }
    }
    Ok((id != 0).then_some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_well_formed_binary_field_is_comparable() {
        let mut b = Buffer::new();
        b.push(vec![
            Cell::Flat([0x33; 32]),
            Cell::Flat([0; 32]),
            Cell::Missing,
            Cell::Text("33".repeat(32)),
        ]);
        let v = b.simulated(4).unwrap();
        assert_eq!(v.flat_sha256(0), Ok(Some([0x33; 32])));
        assert_eq!(v.flat_sha256(1), Ok(None));
        assert_eq!(v.flat_sha256(2), Ok(None));
        assert_eq!(v.flat_sha256(3), Err(Issue::Malformed));
        b.push(vec![Cell::Flat([0x33; 32])]);
        b.simulated(1).unwrap();
        let len = size_of::<EVT_VARIANT>() + 32;
        assert_eq!(
            b.view(len - 1, 1).unwrap().flat_sha256(0),
            Err(Issue::Malformed)
        );
        unsafe {
            (*b.0.as_mut_ptr().cast::<EVT_VARIANT>()).Count = 31;
        }
        assert_eq!(
            b.view(len, 1).unwrap().flat_sha256(0),
            Err(Issue::Malformed)
        );
    }

    #[test]
    fn textual_and_native_guids_use_the_same_order() {
        let text = "{00112233-4455-6677-8899-AABBCCDDEEFF}";
        let expected = 0x00112233445566778899aabbccddeeff_u128;
        assert_eq!(
            guid_text(&text.encode_utf16().collect::<Vec<_>>()),
            Ok(Some(expected))
        );
        let mut b = Buffer::new();
        let offset = size_of::<EVT_VARIANT>();
        // SAFETY: synthetic data lives entirely in our aligned 64 KiB buffer.
        unsafe {
            let base = b.0.as_mut_ptr().cast::<u8>();
            let guid = base.add(offset).cast::<GUID>();
            guid.write(GUID::from_u128(expected));
            base.cast::<EVT_VARIANT>().write(EVT_VARIANT {
                Anonymous: EVT_VARIANT_0 { GuidVal: guid },
                Count: 0,
                Type: EvtVarTypeGuid as u32,
            });
        }
        assert_eq!(b.view(offset + 16, 1).unwrap().guid(0), Ok(Some(expected)));
        assert_eq!(
            b.view(offset + 15, 1).unwrap().guid(0),
            Err(Issue::Malformed)
        );
        assert_eq!(
            guid_text(
                &"00000000-0000-0000-0000-000000000000"
                    .encode_utf16()
                    .collect::<Vec<_>>()
            ),
            Ok(None)
        );
        assert!(guid_text(&text[..35].encode_utf16().collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn bounded_synthetic_rendering_rejects_invalid_pointers_arrays_and_unterminated_text() {
        let mut b = Buffer::new();
        let offset = size_of::<EVT_VARIANT>();
        assert!(b.view(BYTE_LIMIT + 1, 1).is_err());
        assert!(b.view(offset - 1, 1).is_err());
        // SAFETY: fixture writes a single variant and two UTF-16 units into
        // the initialized test buffer. Invalid pointers are never dereferenced.
        let base = b.0.as_mut_ptr().cast::<u8>();
        let ptr = unsafe { base.add(offset).cast::<u16>() };
        let mut v = EVT_VARIANT {
            Anonymous: EVT_VARIANT_0 { StringVal: ptr },
            Count: 0,
            Type: EvtVarTypeString as u32,
        };
        unsafe {
            ptr.write(65);
            base.cast::<EVT_VARIANT>().write(v);
        }
        assert_eq!(
            b.view(offset + 4, 1).unwrap().string(0),
            Ok(Some(&[65_u16][..]))
        );
        assert!(b.view(offset + 2, 1).unwrap().string(0).is_err());
        v.Type |= EVT_VARIANT_TYPE_ARRAY;
        unsafe {
            b.0.as_mut_ptr().cast::<EVT_VARIANT>().write(v);
        }
        assert!(b.view(offset + 4, 1).unwrap().string(0).is_err());
        v.Type = EvtVarTypeString as u32;
        for invalid in [
            std::ptr::null(),
            ptr.wrapping_add(5),
            base.cast::<u16>().cast_const(),
        ] {
            v.Anonymous.StringVal = invalid;
            unsafe {
                b.0.as_mut_ptr().cast::<EVT_VARIANT>().write(v);
            }
            assert!(b.view(offset + 4, 1).unwrap().string(0).is_err());
        }
    }
}
