use bald_elf_types::{Arch, R_RISCV_ALIGN, R_RISCV_CALL_PLT};
use bald_input_fingerprint::{FileSpan, RelaRecords, SecFp, SectionCheck, relocation_windows};

use super::{Comparison, compare_output, equal_gap, matches_output};
use bald_input_patch_spans::union::WindowUnion;

fn section(len: usize, records: &[(u64, u32, u64)]) -> SecFp {
    let bytes = records
        .iter()
        .flat_map(|&(offset, kind, addend)| [offset, u64::from(kind), addend])
        .flat_map(u64::to_le_bytes)
        .collect();
    SecFp {
        sechash: 0,
        winhash: 0,
        eligible: true,
        pad: false,
        executable: false,
        body: FileSpan { offset: 3, len },
        rela: (!records.is_empty()).then_some(RelaRecords::Decoded(bytes)),
        alloc: true,
        relocated: !records.is_empty(),
        check: SectionCheck::Output,
    }
}

#[test]
fn retained_windows_ignore_only_protected_output_bytes() {
    for (arch, kind) in [
        (Arch::X86_64, bald_elf_types::R_X86_64_64),
        (Arch::Aarch64, bald_elf_types::R_AARCH64_ABS64),
        (Arch::Riscv64, bald_elf_types::R_RISCV_64),
        (Arch::Ppc64, 10), // R_PPC64_REL24 protects the call and following nop.
    ] {
        for records in [vec![], vec![(24, kind, 0), (8, kind, 0), (0, kind, 0)]] {
            let sec = section(48, &records);
            let windows = relocation_windows(
                arch,
                sec.rela
                    .as_ref()
                    .map_or(&[], |rela| rela.bytes(&[]).unwrap()),
                sec.body.len,
                true,
            )
            .unwrap();
            let data: Vec<_> = (0..51).collect();
            let mut output = data[3..].to_vec();
            let protected = |at| {
                !records.is_empty()
                    && if arch == Arch::Aarch64 {
                        at < 40 // Allocated AArch64 uses conservative surrounding windows.
                    } else {
                        at < 16 || (24..32).contains(&at)
                    }
            };
            for (at, byte) in output.iter_mut().enumerate() {
                if protected(at) {
                    *byte ^= 128;
                }
            }
            let compare = |out: &[u8]| {
                matches_output(
                    WindowUnion::from_pairs(windows.to_vec()).view(),
                    &sec,
                    &data,
                    Some(&(0, 48)),
                    None,
                    out,
                )
            };
            assert!(compare(&output), "{arch:?}");
            for at in 0..48 {
                output[at] ^= 1;
                assert_eq!(compare(&output), protected(at), "{arch:?}, byte={at}");
                output[at] ^= 1;
            }
            assert!(!matches_output(
                WindowUnion::from_pairs(windows.to_vec()).view(),
                &sec,
                &data,
                Some(&(0, 47)),
                None,
                &output
            ));
            assert!(!compare(&output[..47]));
            assert!(!matches_output(
                WindowUnion::from_pairs(windows.to_vec()).view(),
                &sec,
                &data,
                None,
                None,
                &output
            ));
        }
    }
}

#[test]
fn retained_relaxed_windows_compare_gaps_at_their_shifted_offsets() {
    let sec = section(48, &[(8, R_RISCV_CALL_PLT, 0), (24, R_RISCV_ALIGN, 8)]);
    let windows = relocation_windows(
        Arch::Riscv64,
        sec.rela.as_ref().unwrap().bytes(&[]).unwrap(),
        sec.body.len,
        true,
    )
    .unwrap();
    let data: Vec<_> = (0..51).collect();
    let survivors: Vec<_> = (0..48)
        .filter(|at| !(12..16).contains(at) && !(28..32).contains(at))
        .collect();
    let protected = |at| (8..16).contains(&at) || (24..32).contains(&at);
    let mut output: Vec<_> = survivors.iter().map(|&at| data[at + 3]).collect();
    for (byte, &at) in output.iter_mut().zip(&survivors) {
        if protected(at) {
            *byte ^= 128;
        }
    }
    let deletions = vec![(12, 4), (28, 4)];
    let compare = |out: &[u8], deletions, len| {
        matches_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(0, len)),
            Some(deletions),
            out,
        )
    };
    assert!(compare(&output, &deletions, 40));
    for (offset, &input) in survivors.iter().enumerate() {
        output[offset] ^= 1;
        assert_eq!(
            compare(&output, &deletions, 40),
            protected(input),
            "byte={input}"
        );
        output[offset] ^= 1;
    }
    let outside = vec![(16, 4), (28, 4)];
    let crossing = vec![(14, 4), (28, 4)];
    assert!(!compare(&output, &outside, 40));
    assert!(!compare(&output, &crossing, 40));
    assert!(!compare(&output, &deletions, 41));
    assert!(!compare(&output[..39], &deletions, 40));
}

#[test]
fn changed_gap_plans_preserve_every_protected_and_unchanged_byte() {
    let sec = section(64, &[]);
    let windows = [(8, 16), (24, 32), (40, 48)];
    let gaps = [(0, 8), (16, 24), (32, 40), (48, 64)];
    let data: Vec<_> = (0..67).collect();
    for mask in 0..16 {
        let mut output = vec![197; 74];
        output[5..69].copy_from_slice(&data[3..]);
        for &(start, end) in &windows {
            output[5 + start..5 + end].fill(211);
        }
        let mut expected = Vec::new();
        for (bit, &(start, end)) in gaps.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                output[5 + start] ^= 128;
                output[4 + end] ^= 64;
                expected.push((start, end, start));
            }
        }
        let before = output.clone();
        let comparison = compare_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(5, 64)),
            None,
            &output,
        );
        assert_eq!(comparison.is_unchanged(), mask == 0);
        if mask == 0 {
            continue;
        }
        let Comparison::Gaps(copies) = comparison else {
            panic!("missing changed spans")
        };
        assert_eq!(
            copies
                .iter()
                .map(|c| (c.input_start, c.input_end, c.output_start))
                .collect::<Vec<_>>(),
            expected
        );
        for copy in copies {
            output
                [5 + copy.output_start..5 + copy.output_start + copy.input_end - copy.input_start]
                .copy_from_slice(&data[3 + copy.input_start..3 + copy.input_end]);
        }
        assert_eq!(&output[..5], &before[..5]);
        assert_eq!(&output[69..], &before[69..]);
        for &(start, end) in &windows {
            assert_eq!(&output[5 + start..5 + end], &before[5 + start..5 + end]);
        }
        assert!(matches_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(5, 64)),
            None,
            &output
        ));
    }
}

#[test]
fn changed_gap_plans_require_non_code_and_complete_placement() {
    let mut sec = section(64, &[]);
    let windows = [(8, 16), (24, 32)];
    let data = vec![1; 67];
    let output = vec![2; 64];
    for job in [None, Some((0, 63)), Some((1, 64))] {
        assert!(matches!(
            compare_output(
                WindowUnion::from_pairs(windows.to_vec()).view(),
                &sec,
                &data,
                job.as_ref(),
                None,
                &output
            ),
            Comparison::Changed
        ));
    }
    sec.executable = true;
    assert!(matches!(
        compare_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(0, 64)),
            None,
            &output
        ),
        Comparison::Changed
    ));
    sec.executable = false;
    assert!(matches!(
        compare_output(
            WindowUnion::from_pairs(windows[..1].to_vec()).view(),
            &sec,
            &data,
            Some(&(0, 64)),
            None,
            &output
        ),
        Comparison::Changed
    ));
    assert!(matches!(
        compare_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(0, 64)),
            Some(&vec![]),
            &output
        ),
        Comparison::Changed
    ));
}

#[test]
fn many_changed_gaps_fall_back_to_a_complete_window_patch() {
    let sec = section(320, &[]);
    let windows: Vec<_> = (0..20).map(|i| (i * 16, i * 16 + 8)).collect();
    let data = vec![1; 323];
    let mut output = vec![1; 320];
    for count in [8, 9, 20] {
        for i in 0..count {
            output[i * 16 + 8] = 2;
        }
        let comparison = compare_output(
            WindowUnion::from_pairs(windows.to_vec()).view(),
            &sec,
            &data,
            Some(&(0, 320)),
            None,
            &output,
        );
        if count == 8 {
            let Comparison::Gaps(copies) = comparison else {
                panic!("missing eight spans")
            };
            assert_eq!(copies.len(), 8);
        } else {
            assert!(matches!(comparison, Comparison::Changed));
        }
    }
}

#[test]
fn compact_and_explicit_comparisons_agree_on_every_byte_and_bounded_gap_fallback() {
    for width in [4, 8] {
        use bald_input_patch_spans::union::RegularWindows;
        let len = 3 + 65 * 16;
        let sec = section(len, &[]);
        let compact = RegularWindows::with_width(3, 16, 65, width, len).unwrap();
        let explicit =
            WindowUnion::from_pairs(compact.view().iter().map(|w| (w.start, w.end)).collect());
        let data = vec![0xa5; len + 3];
        let key = |result| match result {
            Comparison::Unchanged => (0, Vec::new()),
            Comparison::Changed => (1, Vec::new()),
            Comparison::Gaps(copies) => (
                2,
                copies
                    .iter()
                    .map(|c| (c.input_start, c.input_end, c.output_start))
                    .collect(),
            ),
        };
        for count in [1, 8, 9, 65] {
            for at in 0..len {
                let mut output = vec![0xa5; len];
                output[at] ^= 128;
                for i in 0..count - 1 {
                    output[3 + width + i * 16] ^= 1;
                }
                let left = compare_output(
                    compact.view(),
                    &sec,
                    &data,
                    Some(&(0, len as u64)),
                    None,
                    &output,
                );
                let right = compare_output(
                    explicit.view(),
                    &sec,
                    &data,
                    Some(&(0, len as u64)),
                    None,
                    &output,
                );
                assert_eq!(key(left), key(right), "count={count}, byte={at}");
            }
        }
    }
}

#[test]
fn exact_gap_equality_checks_all_bytes_at_unaligned_offsets_and_size_boundaries() {
    for len in (0..=65).chain([127, 128, 129, 255, 256, 257]) {
        for left_at in 0..8 {
            for right_at in 0..8 {
                let mut left = vec![0xa5; len + 16];
                let mut right = vec![0x5a; len + 16];
                for at in 0..len {
                    let byte = (at as u8).wrapping_mul(37).wrapping_add(11);
                    left[left_at + at] = byte;
                    right[right_at + at] = byte;
                }
                let a = &left[left_at..left_at + len];
                assert!(equal_gap(a, &right[right_at..right_at + len]));
                for at in 0..len {
                    right[right_at + at] ^= 0x80;
                    assert!(
                        !equal_gap(a, &right[right_at..right_at + len]),
                        "len={len}, byte={at}, offsets={left_at}/{right_at}"
                    );
                    right[right_at + at] ^= 0x80;
                }
            }
        }
    }
    for left_len in 0..=17 {
        for right_len in 0..=17 {
            assert_eq!(
                equal_gap(&vec![9; left_len], &vec![9; right_len]),
                left_len == right_len
            );
        }
    }
    let mut paired = [0; 8];
    paired[0] = 0x80;
    paired[7] = 0x80;
    assert!(!equal_gap(&[0; 8], &paired));
}
