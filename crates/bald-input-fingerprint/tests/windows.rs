use bald_elf_types::{
    Arch, R_RISCV_ALIGN, R_RISCV_CALL_PLT, R_RISCV_RELAX, R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128,
    R_RISCV_SUB_ULEB128,
};
use bald_input_fingerprint::{probe_hash, relocation_windows};

#[test]
fn coalescing_preserves_every_protected_byte_and_every_gap() {
    for (arch, kind) in [
        (Arch::X86_64, bald_elf_types::R_X86_64_64),
        (Arch::Aarch64, bald_elf_types::R_AARCH64_ABS64),
        (Arch::Riscv64, bald_elf_types::R_RISCV_64),
        (Arch::Ppc64, 38), // R_PPC64_ADDR64
    ] {
        for alloc in [false, true] {
            for offsets in [
                vec![],
                vec![0],
                vec![0, 8, 16],
                vec![0, 9, 24],
                vec![24, 0, 8, 8, 4, 32, 48],
                vec![0, 8, 32, 24, 16, 48, 40],
                vec![32, 40, 48, 24, 16, 8, 0],
            ] {
                let mut expected = [false; 64];
                for &offset in &offsets {
                    for (start, end) in windows(arch, &[(offset, kind, 0)], alloc).unwrap() {
                        expected[start..end].fill(true);
                    }
                }
                let records: Vec<_> = offsets.iter().map(|&offset| (offset, kind, 0)).collect();
                let merged = windows(arch, &records, alloc).unwrap();
                let mut actual = [false; 64];
                for &(start, end) in &merged {
                    actual[start..end].fill(true);
                }
                assert_eq!(
                    actual, expected,
                    "{arch:?}, alloc={alloc}, offsets={offsets:?}"
                );
                assert!(merged.windows(2).all(|pair| pair[0].1 < pair[1].0));
            }
        }
    }
}

#[test]
fn adjacent_fields_form_one_run_but_a_single_byte_gap_survives() {
    let field = bald_elf_types::R_X86_64_64;
    assert_eq!(
        windows(
            Arch::X86_64,
            &[(16, field, 0), (0, field, 0), (8, field, 0)],
            true
        )
        .unwrap(),
        [(0, 24)]
    );
    assert_eq!(
        windows(Arch::X86_64, &[(0, field, 0), (9, field, 0)], true).unwrap(),
        [(0, 8), (9, 17)]
    );
}

#[test]
fn probe_hash_sees_paired_top_bit_flips() {
    let original: Vec<u8> = (0..4080u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut edited = original.clone();
    // Bytes 7 and 31 are the top bytes of words 0 and 3: one lane of the
    // old three-lane hash, whose two flips cancelled.
    edited[7] ^= 0x80;
    edited[31] ^= 0x80;
    assert_ne!(probe_hash(&original), probe_hash(&edited));
}

fn windows(
    arch: Arch,
    relocations: &[(u64, u32, u64)],
    alloc: bool,
) -> Option<Vec<(usize, usize)>> {
    let records: Vec<u8> = relocations
        .iter()
        .flat_map(|&(offset, rtype, addend)| {
            [offset, u64::from(rtype), addend].map(u64::to_le_bytes)
        })
        .flatten()
        .collect();
    relocation_windows(arch, &records, 64, alloc)
}

#[test]
fn riscv64_windows_cover_exactly_what_linking_touches() {
    let relocations = [
        (8, R_RISCV_CALL_PLT, 0),
        (8, R_RISCV_RELAX, 0),
        (20, R_RISCV_ALIGN, 14),
        (40, R_RISCV_RVC_JUMP, 0),
        (44, R_RISCV_SET_ULEB128, 0),
        (60, R_RISCV_SUB_ULEB128, 0),
    ];
    let exact = [(8, 16), (20, 34), (40, 42), (44, 54), (60, 64)];
    assert_eq!(windows(Arch::Riscv64, &relocations, true).unwrap(), exact);
    // x86-64 protects a call's field, a GOT load's instruction, and a
    // TLS sequence's whole reach.
    let x86_64 = [
        (8, bald_elf_types::R_X86_64_PLT32, 0),
        (24, bald_elf_types::R_X86_64_REX_GOTPCRELX, 0),
        (40, bald_elf_types::R_X86_64_TLSGD, 0),
    ];
    assert_eq!(
        windows(Arch::X86_64, &x86_64, true).unwrap(),
        [(8, 12), (20, 28), (32, 56)]
    );
    // ALIGN padding past the section end is malformed.
    assert!(windows(Arch::Riscv64, &[(60, R_RISCV_ALIGN, 6)], true).is_none());
}
