use bald_elf_types::{Arch, R_RISCV_ALIGN, R_RISCV_CALL_PLT};
use bald_input_fingerprint::{FileSpan, RelaRecords, SecFp, SectionCheck, relocation_windows};

use super::matches_output;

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
            let compare =
                |out: &[u8]| matches_output(&windows, &sec, &data, Some(&(0, 48)), None, out);
            assert!(compare(&output), "{arch:?}");
            for at in 0..48 {
                output[at] ^= 1;
                assert_eq!(compare(&output), protected(at), "{arch:?}, byte={at}");
                output[at] ^= 1;
            }
            assert!(!matches_output(
                &windows,
                &sec,
                &data,
                Some(&(0, 47)),
                None,
                &output
            ));
            assert!(!compare(&output[..47]));
            assert!(!matches_output(&windows, &sec, &data, None, None, &output));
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
        matches_output(&windows, &sec, &data, Some(&(0, len)), Some(deletions), out)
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
