// Frozen main 0c57cf86f accumulation and rewriting logic.
use super::{FDE, Fde, HEADER, Reader, header, merge_relocatable, table};

fn original(bytes: &mut [u8], big_endian: bool, relocations: &mut [u64]) -> bool {
    let r = Reader { bytes, big_endian };
    let mut tables = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let Ok((table, end)) = table(&r, start, |_, fde| Ok(Some(fde))) else {
            return false;
        };
        let rest = &bytes[end..];
        tables.push(table);
        if rest.iter().all(|&b| b == 0) {
            break;
        }
        start = end.next_multiple_of(8);
        if rest.iter().take(start - end).any(|&b| b != 0) {
            return false;
        }
    }
    let Some(first) = tables.first() else {
        return false;
    };
    let (abi, mut frame_pointer) = (first.abi, true);
    let mut fdes: Vec<Fde> = Vec::new();
    for table in &tables {
        if table.abi != abi {
            return false;
        }
        frame_pointer &= table.frame_pointer;
        fdes.extend(&table.fdes);
    }
    // Where each FDE moves, by its old offset (ascending: tables and their
    // FDEs are in section order).
    let moved = |offset: u64| {
        let k = fdes
            .partition_point(|fde| fde.at as u64 <= offset)
            .checked_sub(1)?;
        let within = offset - fdes[k].at as u64;
        (within < FDE as u64).then_some((HEADER + k * FDE) as u64 + within)
    };
    let Some(new_offsets) = relocations
        .iter()
        .map(|&r| moved(r))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let fre_bytes: usize = fdes.iter().map(|fde| fde.fre_len).sum();
    let num_fres = fdes.iter().map(|fde| fde.num_fres).sum::<u32>();
    let fre_start = HEADER + fdes.len() * FDE;
    if fre_start + fre_bytes > bytes.len() || u32::try_from(fre_start + fre_bytes).is_err() {
        return false;
    }
    let mut merged = vec![0; bytes.len()];
    let counts = [fdes.len() as u32, num_fres, fre_bytes as u32];
    header(&mut merged, big_endian, abi, frame_pointer, counts);
    let mut fre_at = 0;
    for (k, fde) in fdes.iter().enumerate() {
        let at = HEADER + k * FDE;
        merged[at..at + FDE].copy_from_slice(&bytes[fde.at..fde.at + FDE]);
        let offset = fre_at as u32;
        let offset = if big_endian {
            offset.to_be_bytes()
        } else {
            offset.to_le_bytes()
        };
        merged[at + 8..at + 12].copy_from_slice(&offset);
        let to = fre_start + fre_at;
        merged[to..to + fde.fre_len].copy_from_slice(&bytes[fde.fres..fde.fres + fde.fre_len]);
        fre_at += fde.fre_len;
    }
    bytes.copy_from_slice(&merged);
    relocations.copy_from_slice(&new_offsets);
    true
}

fn put32(bytes: &mut [u8], at: usize, value: u32, be: bool) {
    bytes[at..at + 4].copy_from_slice(&if be {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
}

fn input(count: usize, seed: usize, be: bool) -> Vec<u8> {
    let mut bytes = vec![0; HEADER + count * FDE];
    let mut fres = Vec::new();
    let mut rows = 0;
    for i in 0..count {
        let at = HEADER + i * FDE;
        let address_kind = (i + seed) % 3;
        let address_size = 1 << address_kind;
        let num_rows = (seed + i) % 4;
        for (field, value) in [(0, seed + i), (4, i + 1), (8, fres.len()), (12, num_rows)] {
            put32(&mut bytes, at + field, value as u32, be);
        }
        bytes[at + 16] = address_kind as u8 | ((seed as u8) & 0xf0);
        bytes[at + 17..at + 20].copy_from_slice(&[seed as u8, 0x81, 0xfe]);
        for row in 0..num_rows {
            let width_kind = (seed + row) % 3;
            let offsets = (i + row) % 5;
            let info = (width_kind << 5) | (offsets << 1) | (row % 2);
            let start = fres.len();
            fres.resize(
                start + address_size + 1 + offsets * (1 << width_kind),
                seed as u8,
            );
            fres[start + address_size] = info as u8;
        }
        rows += num_rows;
    }
    header(
        &mut bytes,
        be,
        [3, 0, 0xf8],
        seed.is_multiple_of(2),
        [count as u32, rows as u32, fres.len() as u32],
    );
    bytes.extend(fres);
    bytes
}

#[test]
fn accumulation_matches_original_for_varied_tables_and_relocation_orders() {
    let mut seed = 101u64;
    let mut next = |limit| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 32) as usize % limit
    };
    for case in 0..600 {
        let be = case % 2 == 0;
        let mut bytes = Vec::new();
        let mut relocations = Vec::new();
        for group in 0..next(10) {
            bytes.resize(bytes.len().next_multiple_of(8), 0);
            let start = bytes.len();
            let count = next(100);
            let table = input(count, next(1000), be);
            bytes.extend(table);
            for i in 0..count {
                // Relocations may repeat, skip entries or name an interior
                // field: all accepted coordinates must retain their order.
                for _ in 0..next(4) {
                    relocations.push((start + HEADER + i * FDE + next(FDE)) as u64);
                }
            }
            if case % 7 == 0 && group != 0 {
                bytes[start + 4] = 4; // incompatible ABI
            }
        }
        for i in (1..relocations.len()).rev() {
            relocations.swap(i, next(i + 1));
        }
        if case % 5 == 0 {
            relocations.push(0); // outside every FDE
        }
        if case % 11 == 0 {
            let len = bytes.len().saturating_sub(next(4));
            bytes.truncate(len);
        }
        if case % 13 == 0 {
            relocations.push(u64::MAX); // fail after every valid descriptor
        }
        if case % 3 != 0 {
            relocations.sort_unstable();
        }
        let mut expected_bytes = bytes.clone();
        let mut expected_relocs = relocations.clone();
        let expected = original(&mut expected_bytes, be, &mut expected_relocs);
        let actual = merge_relocatable(&mut bytes, be, &mut relocations);
        assert_eq!(actual, expected, "case {case}: status");
        assert_eq!(bytes, expected_bytes, "case {case}: bytes");
        assert_eq!(
            relocations, expected_relocs,
            "case {case}: relocation order"
        );
    }
}

#[test]
fn late_abi_failure_leaves_all_inputs_untouched() {
    for be in [false, true] {
        let mut bytes = input(256, 2, be);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let next = bytes.len();
        bytes.extend(input(128, 3, be));
        bytes[next + 4] = 4;
        let before = bytes.clone();
        let mut relocations = [HEADER as u64, (next + HEADER) as u64];
        let expected = relocations;
        assert!(!merge_relocatable(&mut bytes, be, &mut relocations));
        assert_eq!(bytes, before);
        assert_eq!(relocations, expected);
    }
}

#[test]
fn single_table_intervals_match_reference_with_headers_gaps_and_interior_offsets() {
    for be in [false, true] {
        for count in [0, 1, 2, 17, 256] {
            for (auxiliary, gap) in [(0, 0), (8, 0), (0, 12), (8, 12)] {
                let mut source = input(count, 23, be);
                source.splice(HEADER..HEADER, std::iter::repeat_n(0xa5, auxiliary + gap));
                source[7] = auxiliary as u8;
                put32(&mut source, 20, gap as u32, be);
                put32(&mut source, 24, (gap + count * FDE) as u32, be);
                let first = HEADER + auxiliary + gap;
                let end = first + count * FDE;
                let interior: Vec<_> = (first..end).rev().map(|at| at as u64).collect();
                let cases = [
                    interior.clone(),
                    vec![],
                    vec![first as u64],
                    vec![(first - 1) as u64],
                    vec![end as u64],
                    vec![u64::MAX],
                    interior.into_iter().chain([end as u64]).collect(),
                ];
                for offsets in cases {
                    let mut expected = source.clone();
                    let mut expected_offsets = offsets.clone();
                    let expected_status = original(&mut expected, be, &mut expected_offsets);
                    let mut actual = source.clone();
                    let mut actual_offsets = offsets;
                    assert_eq!(
                        merge_relocatable(&mut actual, be, &mut actual_offsets),
                        expected_status
                    );
                    assert_eq!(actual, expected);
                    assert_eq!(actual_offsets, expected_offsets);
                }
            }
        }
    }
}

#[test]
fn fde_padding_cannot_borrow_from_the_following_table() {
    for be in [false, true] {
        let mut first = input(1, 0, be); // one FDE, no FREs
        // The declared end lies inside the FDE's copied padding. The rest of
        // the section is available, but is not part of this descriptor table.
        put32(&mut first, 24, 17, be);
        first[45..48].fill(0);
        first.extend(input(1, 1, be));
        let before = first.clone();
        let mut offsets = [HEADER as u64, (48 + HEADER) as u64];
        let expected = offsets;
        assert!(!merge_relocatable(&mut first, be, &mut offsets));
        assert_eq!(first, before);
        assert_eq!(offsets, expected);
    }
}

#[test]
fn every_truncated_tail_after_a_valid_table_is_atomic() {
    for be in [false, true] {
        let mut prefix = input(3, 29, be);
        prefix.resize(prefix.len().next_multiple_of(8), 0);
        let second = input(3, 31, be);
        for end in 1..second.len() {
            let mut bytes = prefix.clone();
            bytes.extend(&second[..end]);
            let before = bytes.clone();
            let mut offsets = [HEADER as u64, (prefix.len() + HEADER) as u64];
            let expected = offsets;
            assert!(
                !merge_relocatable(&mut bytes, be, &mut offsets),
                "tail {end}"
            );
            assert_eq!(bytes, before);
            assert_eq!(offsets, expected);
        }
    }
}
