//! Private parallel scans; no member unit is published until GNU names certify.
use anyhow::Result;
use bald_input_archive::{Member, index::Index};
use bald_input_scan::{MemberScan, is_bitcode, scan_member_retained};
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use rayon::prelude::*;
pub(super) struct Pending<'a> {
    pub member: Member<'a>,
    pub offset: usize,
    pub scan: Option<MemberScan<'a>>,
}
pub(super) fn prepare<'a>(
    storage: &'a LinkStorage,
    members: Vec<Member<'a>>,
    spans: Vec<(usize, usize)>,
    index: &Index<'a>,
    rlib: bool,
    min_len: usize,
) -> Result<Vec<Pending<'a>>> {
    if index.groups().is_none() {
        anyhow::ensure!(index.validate().is_some(), "malformed GNU archive index");
    }
    members
        .into_par_iter()
        .zip(spans.into_par_iter())
        .with_min_len(min_len)
        .map(|(member, (offset, _))| {
            let elf = member.data.starts_with(b"\x7fELF");
            let nonrel = elf
                && member.data.get(16..18).is_some_and(|kind| {
                    if member.data[5] == bald_elf_types::ELFDATA2MSB { kind != [0, 1] } else { kind != [1, 0] }
                });
            let native = !index.is_empty(offset)
                && !nonrel
                && (elf || is_bitcode(member.data))
                && !(rlib && member.name.ends_with("(lib.rmeta)"));
            let scan = if native { Some(scan_member_retained(storage, member.name, member.data)?) } else { None };
            Ok(Pending { member, offset, scan })
        })
        .collect()
}
pub(super) fn certify(index: &Index<'_>, pending: &[Pending<'_>]) -> bool {
    let Some(groups) = index.groups() else {
        return false;
    };
    let mut bytes = index.bytes();
    for (offset, rows) in groups {
        let Ok(at) = pending.binary_search_by_key(offset, |pending| pending.offset) else {
            return false;
        };
        let record = &pending[at];
        let Some(scan) = &record.scan else {
            return false;
        };
        if scan.is_lto || !scan.metadata.first().is_some_and(|row| row.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0) {
            return false;
        }
        let mut count = 0;
        for symbol in scan.symbols {
            let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = *symbol else {
                continue;
            };
            let Some(prefix) = bytes.get(..name.len() + 1) else {
                return false;
            };
            // PLAIN_NATIVE_MEMBER certifies an untranscoded native scan:
            // every name and its terminating NUL belongs to original data.
            let start = name.as_ptr() as usize - record.member.data.as_ptr() as usize;
            let end = start + name.len() + 1;
            debug_assert!(end <= record.member.data.len());
            // SAFETY: private records are created only by the full native
            // scanner; its plain certificate proves the range above.
            let encoded = unsafe { record.member.data.get_unchecked(start..end) };
            debug_assert_eq!(encoded.last(), Some(&0));
            if !equal(encoded, prefix) {
                return false;
            }
            bytes = &bytes[prefix.len()..];
            count += 1;
        }
        if count != rows.len() {
            return false;
        }
    }
    // Each declared row consumed exactly one native non-NUL name and its
    // NUL. Trailing bytes beyond the header count retain GNU's old treatment.
    true
}
#[inline(always)]
fn equal(left: &[u8], right: &[u8]) -> bool {
    let length = left.len();
    if length > 16 {
        return left == right;
    }
    if length >= 8 {
        // SAFETY: both slices have the same proven length, at least8.
        unsafe {
            left.as_ptr().cast::<u64>().read_unaligned() == right.as_ptr().cast::<u64>().read_unaligned()
                && left.as_ptr().add(length - 8).cast::<u64>().read_unaligned()
                    == right.as_ptr().add(length - 8).cast::<u64>().read_unaligned()
        }
    } else if length >= 4 {
        // SAFETY: both slices have the same proven length, at least4.
        unsafe {
            left.as_ptr().cast::<u32>().read_unaligned() == right.as_ptr().cast::<u32>().read_unaligned()
                && left.as_ptr().add(length - 4).cast::<u32>().read_unaligned()
                    == right.as_ptr().add(length - 4).cast::<u32>().read_unaligned()
        }
    } else {
        left == right
    }
}

#[cfg(test)]
mod tests {
    use super::{Pending, certify, equal};
    use bald_input_archive::{Member, index::Index};
    use bald_input_scan::MemberScan;
    use bald_input_types::{GsymMeta, LazySym};
    #[test]
    fn cached_rows_certify_arbitrary_native_offsets_and_reject_every_bad_group() {
        let data = b"\0left\0right\0";
        let symbols =
            [LazySym::StrongDef(&data[6..11]), LazySym::StrongUndef(b"outside"), LazySym::StrongDef(&data[1..5])];
        let mut metadata = [GsymMeta { len: 0, flags: 0, h: 0, c: 0 }; 3];
        metadata[0].flags = GsymMeta::PLAIN_NATIVE_MEMBER;
        let scan = MemberScan {
            symbols: &symbols,
            metadata: &metadata,
            is_lto: false,
            summary_known: true,
            has_deplibs: false,
            has_object_only: false,
        };
        for (names, count, offset, accepted) in [
            (b"right\0left\0".as_slice(), 2u32, 64u32, true),
            (b"right\0other\0", 2, 64, false),
            (b"right\0left\0extra\0", 3, 64, false),
            (b"right\0left\0", 2, 80, false),
            (b"left\0right\0", 2, 64, false),
        ] {
            let mut bytes = count.to_be_bytes().to_vec();
            for _ in 0..count {
                bytes.extend(offset.to_be_bytes());
            }
            bytes.extend(names);
            let index = Index::parse(&bytes, false).unwrap();
            let records = [Pending { member: Member { name: "a(member)", data }, offset: 64, scan: Some(scan) }];
            assert_eq!(certify(&index, &records), accepted, "{names:?}");
        }
        let unproven = [GsymMeta { len: 0, flags: 0, h: 0, c: 0 }; 3];
        let scan = MemberScan { metadata: &unproven, ..scan };
        let bytes = [1u32.to_be_bytes().as_slice(), 64u32.to_be_bytes().as_slice(), b"right\0"].concat();
        let index = Index::parse(&bytes, false).unwrap();
        assert!(!certify(
            &index,
            &[Pending { member: Member { name: "a(member)", data }, offset: 64, scan: Some(scan) }]
        ));
    }
    #[test]
    fn encoded_equality_is_exact_at_every_word_and_long_name_boundary() {
        for length in 0..140 {
            let bytes: Vec<u8> = (0..length).map(|i| ((i * 73 + length) % 256) as u8).collect();
            assert!(equal(&bytes, &bytes));
            for at in 0..length {
                let mut changed = bytes.clone();
                changed[at] ^= 0x80;
                assert!(!equal(&bytes, &changed), "length {length} byte {at}");
            }
        }
    }
}
