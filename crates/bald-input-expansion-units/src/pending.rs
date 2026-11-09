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
    pub included: bool,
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
            let included = !index.is_empty(offset);
            let native = included
                && !nonrel
                && (elf || is_bitcode(member.data))
                && !(rlib && member.name.ends_with("(lib.rmeta)"));
            let scan = if native { Some(scan_member_retained(storage, member.name, member.data)?) } else { None };
            Ok(Pending { member, offset, scan, included })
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
        if scan.is_lto {
            return false;
        }
        let plain = scan.metadata.first().is_some_and(|row| row.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0);
        let rest = if plain {
            group::<true>(record, scan, bytes, rows.len())
        } else {
            group::<false>(record, scan, bytes, rows.len())
        };
        let Some(rest) = rest else {
            return false;
        };
        bytes = rest;
    }
    // Each declared row consumed exactly one native non-NUL name and its
    // NUL. Trailing bytes beyond the header count retain GNU's old treatment.
    true
}
#[inline(always)]
fn group<'a, const PLAIN: bool>(
    record: &Pending<'_>,
    scan: &MemberScan<'_>,
    mut bytes: &'a [u8],
    expected: usize,
) -> Option<&'a [u8]> {
    let mut count = 0;
    for symbol in scan.symbols {
        let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = *symbol else {
            continue;
        };
        let prefix = bytes.get(..name.len() + 1)?;
        let encoded = if PLAIN {
            // The private full-scan certificate proves original-data names.
            let start = name.as_ptr() as usize - record.member.data.as_ptr() as usize;
            let end = start + name.len() + 1;
            debug_assert!(end <= record.member.data.len());
            // SAFETY: PLAIN is selected only for the original native table.
            unsafe { record.member.data.get_unchecked(start..end) }
        } else {
            // Weak/COMDAT/common names can prove membership too, without
            // claiming PLAIN eligibility or changing any semantic metadata.
            let start = (name.as_ptr() as usize).checked_sub(record.member.data.as_ptr() as usize)?;
            let end = start.checked_add(name.len())?.checked_add(1)?;
            let encoded = record.member.data.get(start..end)?;
            if encoded.last() != Some(&0) {
                return None;
            }
            encoded
        };
        debug_assert_eq!(encoded.last(), Some(&0));
        if !equal(encoded, prefix) {
            return None;
        }
        bytes = &bytes[prefix.len()..];
        count += 1;
    }
    (count == expected).then_some(bytes)
}
#[inline(always)]
fn equal(left: &[u8], right: &[u8]) -> bool {
    let length = left.len();
    if length > 16 {
        // Keep a single final byte from forcing another libc SIMD block.
        if length > 32 && length % 32 == 1 {
            return left[length - 1] == right[length - 1] && left[..length - 1] == right[..length - 1];
        }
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
            let records =
                [Pending { member: Member { name: "a(member)", data }, offset: 64, scan: Some(scan), included: true }];
            assert_eq!(certify(&index, &records), accepted, "{names:?}");
        }
        let unproven = [GsymMeta { len: 0, flags: 0, h: 0, c: 0 }; 3];
        let scan = MemberScan { metadata: &unproven, ..scan };
        let bytes = [1u32.to_be_bytes().as_slice(), 64u32.to_be_bytes().as_slice(), b"right\0"].concat();
        let index = Index::parse(&bytes, false).unwrap();
        assert!(!certify(
            &index,
            &[Pending { member: Member { name: "a(member)", data }, offset: 64, scan: Some(scan), included: true }]
        ));
    }
    #[test]
    fn encoded_equality_is_exact_at_every_word_and_long_name_boundary() {
        for length in 0..=513 {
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

#[cfg(test)]
mod native_tests {
    use super::{Pending, certify};
    use bald_input_archive::{Member, index::Index};
    use bald_input_scan::scan_member_retained;
    use bald_input_storage::LinkStorage;
    use bald_input_types::{GsymMeta, LazySym};
    fn object(name: &[u8], info: u8, section: u16) -> Vec<u8> {
        let names = b"\0.text\0.strtab\0.symtab\0.shstrtab\0.group\0";
        let text = 64 + 6 * 64;
        let strings = text + 1;
        let symbols = (strings + name.len() + 2 + 7) & !7;
        let shstr = symbols + 48;
        let group = (shstr + names.len() + 3) & !3;
        let mut data = vec![0; group + 8];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[40..48].copy_from_slice(&64u64.to_le_bytes());
        for (at, value) in [(52, 64u16), (58, 64), (60, 6), (62, 4)] {
            data[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        data[text] = 0xc3;
        data[strings + 1..strings + 1 + name.len()].copy_from_slice(name);
        data[symbols + 24..symbols + 28].copy_from_slice(&1u32.to_le_bytes());
        data[symbols + 28] = info;
        data[symbols + 30..symbols + 32].copy_from_slice(&section.to_le_bytes());
        data[shstr..shstr + names.len()].copy_from_slice(names);
        data[group..group + 4].copy_from_slice(&1u32.to_le_bytes());
        data[group + 4..group + 8].copy_from_slice(&1u32.to_le_bytes());
        let grouped = info >> 4 == 2;
        for (i, nm, kind, flags, at, size, link, first, entry) in [
            (1, 1u32, 1u32, if grouped { 518u64 } else { 6 }, text, 1, 0u32, 0u32, 0u64),
            (2, 7, 3, 0, strings, name.len() + 2, 0, 0, 0),
            (3, 15, 2, 0, symbols, 48, 2, 1, 24),
            (4, 23, 3, 0, shstr, names.len(), 0, 0, 0),
            (5, 33, if grouped { 17 } else { 0 }, 0, group, 8, 3, 1, 4),
        ] {
            let h = 64 + i * 64;
            data[h..h + 4].copy_from_slice(&nm.to_le_bytes());
            data[h + 4..h + 8].copy_from_slice(&kind.to_le_bytes());
            data[h + 8..h + 16].copy_from_slice(&flags.to_le_bytes());
            data[h + 24..h + 32].copy_from_slice(&(at as u64).to_le_bytes());
            data[h + 32..h + 40].copy_from_slice(&(size as u64).to_le_bytes());
            data[h + 40..h + 44].copy_from_slice(&link.to_le_bytes());
            data[h + 44..h + 48].copy_from_slice(&first.to_le_bytes());
            data[h + 56..h + 64].copy_from_slice(&entry.to_le_bytes());
        }
        data
    }
    #[test]
    fn native_weak_comdat_common_and_version_metadata_survive_exact_proof() {
        for (name, info, section) in [(b"weak".as_slice(), 0x22, 1), (b"weak@@VER", 0x22, 1), (b"common", 0x11, 0xfff2)]
        {
            let data = object(name, info, section);
            let storage = LinkStorage::new();
            let scan = scan_member_retained(&storage, "native.o", &data).unwrap();
            let row = scan.metadata[0];
            let before = (row.len, row.flags, row.h, row.c);
            assert_eq!(row.flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0);
            if info == 0x22 {
                assert_ne!(row.flags & GsymMeta::GROUPED_DEFINITION, 0);
            }
            if name == b"weak@@VER" {
                assert_ne!(row.flags & GsymMeta::DEFAULT_VERSION, 0);
            }
            let mut bytes = [1u32.to_be_bytes(), 64u32.to_be_bytes()].concat();
            bytes.extend(name);
            bytes.push(0);
            let index = Index::parse(&bytes, false).unwrap();
            let records = [Pending {
                member: Member { name: "a(native.o)", data: &data },
                offset: 64,
                scan: Some(scan),
                included: true,
            }];
            assert!(certify(&index, &records));
            let row = scan.metadata[0];
            assert_eq!((row.len, row.flags, row.h, row.c), before);
            assert!(matches!(scan.symbols[0], LazySym::Def(_) | LazySym::Common(_)));
            let outside = [LazySym::Def(b"outside")];
            let fake = bald_input_scan::MemberScan { symbols: &outside, ..scan };
            let bytes = [1u32.to_be_bytes().as_slice(), 64u32.to_be_bytes().as_slice(), b"outside\0"].concat();
            let index = Index::parse(&bytes, false).unwrap();
            assert!(!certify(
                &index,
                &[Pending {
                    member: Member { name: "a(native.o)", data: &data },
                    offset: 64,
                    scan: Some(fake),
                    included: true
                }]
            ));
        }
    }
}
