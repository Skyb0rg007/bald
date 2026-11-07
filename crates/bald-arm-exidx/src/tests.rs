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
