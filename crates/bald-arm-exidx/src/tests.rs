use super::{Description, table_references, unwind_kind};
use bald_elf_arm::EXIDX_CANTUNWIND;

#[test]
fn rewriting_unwind_inputs_preserves_adjacent_output_contents() {
    use bald_layout_script_types::OutSecs;
    let mut outputs = OutSecs::default();
    let id = outputs.get_script_sec(b".ARM.exidx", 2, 0x7000_0001, 0);
    let section = &mut outputs.secs[id];
    section.addr = 0x2000;
    section.size = 40;
    let mut image = vec![0xa5; 40];
    super::write_table(
        &mut image,
        section,
        &[(8, 16)],
        vec![(0x1000, 0x80b0_b0b0, None, true), (0x1020, EXIDX_CANTUNWIND, None, false)],
        false,
        true,
        None,
    )
    .unwrap();
    assert_eq!(&image[..8], &[0xa5; 8]);
    assert_eq!(&image[24..], &[0xa5; 16]);
    let first = u32::from_le_bytes(image[8..12].try_into().unwrap());
    assert_eq!(super::prel31(first, 0x2008), 0x1000);
}

#[test]
fn unwind_references_preserve_membership_for_arbitrary_offsets() {
    for count in [0, 1, 2, 7, 257, 1024] {
        let mut offsets: Vec<_> = (0..count as u64 * 8 + 16).filter(|at| (at * 73 + at / 11) % 13 < 3).collect();
        offsets.extend([0, 4, 4, u64::from(u32::MAX) + 5, u64::MAX]);
        for reverse in [false, true] {
            if reverse {
                offsets.reverse();
            }
            let references = table_references(count, offsets.iter().copied());
            assert_eq!(references.len(), count);
            for (entry, &referenced) in references.iter().enumerate() {
                let expected = offsets.contains(&(entry as u64 * 8 + 4));
                assert_eq!(referenced, expected, "entry {entry}");
                for word in [0, EXIDX_CANTUNWIND, 0x8000_0000, 0x80b0_b0b0] {
                    assert!(unwind_kind(word, referenced) == unwind_kind(word, expected));
                    if referenced {
                        assert!(unwind_kind(word, referenced) == Description::Table);
                    }
                }
            }
        }
        assert_eq!(table_references(count, std::iter::empty()), vec![false; count]);
    }
}

/// Run with --release --ignored --nocapture. Measures the membership work
/// in unwind reservation, including temporary allocation and destruction.
#[test]
#[ignore = "component performance measurement"]
fn unwind_reference_scaling() {
    use std::{hint::black_box, time::Instant};
    for count in [1, 16, 1024, 16_384] {
        for shape in ["text", "mixed", "reversed"] {
            let mut offsets: Vec<_> = (0..count as u64)
                .flat_map(|entry| {
                    let base = entry * 8;
                    match shape {
                        "text" => vec![base],
                        "mixed" => vec![base, base + 4],
                        _ => vec![base + 4],
                    }
                })
                .collect();
            if shape == "reversed" {
                offsets.reverse();
            }
            let expected: Vec<_> = (0..count).map(|entry| offsets.contains(&(entry as u64 * 8 + 4))).collect();
            assert_eq!(table_references(count, offsets.iter().copied()), expected);
            let iterations = if count >= 16_384 { 5 } else { 1000 };
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(table_references(black_box(count), black_box(&offsets).iter().copied()));
            }
            println!("entries={count} shape={shape} iterations={iterations} ns={}", start.elapsed().as_nanos());
        }
    }
}

#[test]
fn prel31_range_checks_signed_bounds_and_32_bit_wrap() {
    use super::in_prel31;
    for (target, place, fits) in [
        (0x3fff_ffff, 0, true),
        (0x4000_0000, 0, false),
        (0, 0x4000_0000, true),
        (0, 0x4000_0001, false),
        (0xffff_fff0, 0x10, true),
        (0xffff_0000, 0x8000_0000, false),
    ] {
        assert_eq!(in_prel31(target, place), fits);
    }
}

#[test]
fn unused_leading_slots_repeat_real_coverage_without_changing_lookup() {
    use bald_layout_script_types::OutSecs;
    for merge in [false, true] {
        let mut outputs = OutSecs::default();
        let id = outputs.get_script_sec(b".ARM.exidx", 2, 0x7000_0001, 0);
        let section = &mut outputs.secs[id];
        section.addr = 0x4000;
        section.size = 40;
        let mut image = vec![0; 40];
        super::write_table(
            &mut image,
            section,
            &[],
            vec![
                (0x1000, EXIDX_CANTUNWIND, None, false),
                (0x1010, EXIDX_CANTUNWIND, None, false),
                (0x1100, 0x80a8b0b0, None, true),
                (0x1200, EXIDX_CANTUNWIND, None, false),
                (0x1300, EXIDX_CANTUNWIND, None, false),
            ],
            false,
            merge,
            None,
        )
        .unwrap();
        let rows: Vec<_> = image
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .map(|(i, row)| {
                (
                    super::prel31(u32::from_le_bytes(row[..4].try_into().unwrap()), 0x4000 + i as u64 * 8),
                    u32::from_le_bytes(row[4..].try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(rows, [(0x1100, 0x80a8b0b0), (0x1100, 0x80a8b0b0), (0x1100, 0x80a8b0b0), (0x1200, 1), (0x1300, 1)]);
        for pc in [0x1000, 0x1010, 0x10ff, 0x1100, 0x11ff, 0x1200, 0x12ff, 0x1300] {
            let index = rows.partition_point(|e| e.0 <= pc);
            let description = index.checked_sub(1).map_or(EXIDX_CANTUNWIND, |i| rows[i].1);
            assert_eq!(description, if (0x1100..0x1200).contains(&pc) { 0x80a8b0b0 } else { 1 });
        }
    }
}

#[test]
fn used_leading_thunk_and_real_cantunwind_remain_required() {
    use bald_layout_script_types::OutSecs;
    let mut outputs = OutSecs::default();
    let id = outputs.get_script_sec(b".ARM.exidx", 2, 0x7000_0001, 0);
    let section = &mut outputs.secs[id];
    section.addr = 0x4000;
    section.size = 32;
    let mut image = vec![0; 32];
    super::write_table(
        &mut image,
        section,
        &[],
        vec![
            (0x1000, EXIDX_CANTUNWIND, None, true),
            (0x1100, 0x80a8b0b0, None, true),
            (0x1200, EXIDX_CANTUNWIND, None, true),
            (0x1300, EXIDX_CANTUNWIND, None, false),
        ],
        false,
        true,
        None,
    )
    .unwrap();
    for (i, address) in [0x1000, 0x1100, 0x1200, 0x1300].into_iter().enumerate() {
        assert_eq!(
            super::prel31(u32::from_le_bytes(image[i * 8..i * 8 + 4].try_into().unwrap()), 0x4000 + i as u64 * 8),
            address
        );
    }
}

#[test]
fn synthetic_prefix_does_not_reserve_required_unwind_coverage() {
    let entries = vec![
        (0, 0, 0, Description::CantUnwind),
        (0, 4, 1, Description::Inline(0x80a8b0b0)),
        (0, 8, 1, Description::Inline(0x80a8b0b0)),
        (0, 12, 1, Description::Inline(0x80a8b0b0)),
        (0, 16, 1, Description::Inline(0x80a8b0b0)),
    ];
    assert_eq!(super::room(&mut entries.clone(), 4, true, true), 4);
    assert_eq!(super::room(&mut entries.clone(), 4, true, false), 5);
    let mut used_thunk = entries;
    used_thunk[0].2 = 1;
    assert_eq!(super::room(&mut used_thunk, 4, true, false), 6);
}

#[test]
fn spare_slots_use_later_boundaries_before_repeating_leading_coverage() {
    use bald_layout_script_types::OutSecs;
    for (merge, slots) in [(true, 4), (false, 5)] {
        let mut outputs = OutSecs::default();
        let id = outputs.get_script_sec(b".ARM.exidx", 2, 0x7000_0001, 0);
        let section = &mut outputs.secs[id];
        section.addr = 0x4000;
        section.size = slots * 8;
        let mut image = vec![0; section.size as usize];
        let entries = std::iter::once((0x1000, EXIDX_CANTUNWIND, None, false))
            .chain((0..4).map(|i| (0x1100 + i * 0x10, 0x80a8b0b0, None, true)))
            .chain(std::iter::once((0x1140, EXIDX_CANTUNWIND, None, false)))
            .collect();
        super::write_table(&mut image, section, &[], entries, false, merge, None).unwrap();
        let rows: Vec<_> = image
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .map(|(i, row)| {
                (
                    super::prel31(u32::from_le_bytes(row[..4].try_into().unwrap()), 0x4000 + i as u64 * 8),
                    u32::from_le_bytes(row[4..].try_into().unwrap()),
                )
            })
            .collect();
        assert!(rows.windows(2).all(|pair| pair[0].0 < pair[1].0), "{rows:?}");
        assert_eq!(rows.first(), Some(&(0x1100, 0x80a8b0b0)));
        assert_eq!(rows.last(), Some(&(0x1140, EXIDX_CANTUNWIND)));
        for pc in 0x1100..0x1140 {
            let index = rows.partition_point(|entry| entry.0 <= pc);
            assert_eq!(rows[index - 1].1, 0x80a8b0b0);
        }
    }
}
