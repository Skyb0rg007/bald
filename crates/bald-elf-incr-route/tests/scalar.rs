use bald_elf_incr_route::scalar_changes;
use bald_elf_types::{Arch, R_X86_64_64, R_X86_64_GOTPCREL, R_X86_64_PC32, R_X86_64_PLT32};
fn row(kind: u32, symbol: u32, addend: i64) -> [u8; 24] {
    let mut bytes = [0; 24];
    bytes[..8].copy_from_slice(&4u64.to_le_bytes());
    bytes[8..12].copy_from_slice(&kind.to_le_bytes());
    bytes[12..16].copy_from_slice(&symbol.to_le_bytes());
    bytes[16..].copy_from_slice(&addend.to_le_bytes());
    bytes
}
#[test]
fn deferred_scalar_words_cover_type_symbol_and_both_halves_of_addend() {
    let old = row(R_X86_64_PC32, 7, 0);
    let new = row(R_X86_64_PLT32, 11, -4);
    let change = scalar_changes(Arch::X86_64, &old, &new).unwrap();
    assert_eq!(change.len(), 1);
    let mut repaired = old;
    for (i, word) in change[0].words.iter().enumerate() {
        if change[0].mask & (1 << i) != 0 {
            repaired[8 + i * 4..12 + i * 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    assert_eq!(repaired, new);
    assert_eq!(change[0].ordinal, 0);
    assert!(scalar_changes(Arch::Aarch64, &old, &new).is_none());
    assert!(scalar_changes(Arch::X86_64, &old, &old).is_none());
    let mut bad = new;
    bad[0] ^= 1;
    assert!(scalar_changes(Arch::X86_64, &old, &bad).is_none());
    assert!(scalar_changes(Arch::X86_64, &old, &row(R_X86_64_GOTPCREL, 7, 0)).is_none());
    assert!(scalar_changes(Arch::X86_64, &old[..23], &new[..23]).is_none());
}

#[test]
fn absolute_pointer_edits_keep_the_eight_byte_arithmetic_family() {
    let old = row(R_X86_64_64, 7, i64::MIN + 1);
    let new = row(R_X86_64_64, 11, i64::MAX);
    let changes = scalar_changes(Arch::X86_64, &old, &new).unwrap();
    let mut repaired = old;
    for (i, word) in changes[0].words.iter().enumerate() {
        if changes[0].mask & (1 << i) != 0 {
            repaired[8 + i * 4..12 + i * 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    assert_eq!(repaired, new);
    assert!(scalar_changes(Arch::X86_64, &old, &row(R_X86_64_PC32, 11, 0)).is_none());
    assert!(scalar_changes(Arch::X86_64, &row(R_X86_64_PLT32, 7, -4), &new).is_none());
    assert!(scalar_changes(Arch::Aarch64, &old, &new).is_none());
}

#[test]
fn additional_scalar_widths_keep_exact_arithmetic_kinds_and_fixed_coordinates() {
    for kind in [
        bald_elf_types::R_X86_64_32,
        bald_elf_types::R_X86_64_32S,
        bald_elf_types::R_X86_64_PC64,
    ] {
        let old = row(kind, 7, 0);
        let new = row(kind, 11, -5);
        let changes = scalar_changes(Arch::X86_64, &old, &new).unwrap();
        assert_eq!(changes.len(), 1);
        let mut repaired = old;
        for (i, word) in changes[0].words.iter().enumerate() {
            if changes[0].mask & (1 << i) != 0 {
                repaired[8 + i * 4..12 + i * 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        assert_eq!(repaired, new);
        let mut moved = new;
        moved[0] += 1;
        assert!(scalar_changes(Arch::X86_64, &old, &moved).is_none());
        assert!(scalar_changes(Arch::Aarch64, &old, &new).is_none());
        for other in [
            R_X86_64_64,
            R_X86_64_PC32,
            bald_elf_types::R_X86_64_32,
            bald_elf_types::R_X86_64_32S,
            bald_elf_types::R_X86_64_PC64,
        ] {
            if other != kind {
                assert!(scalar_changes(Arch::X86_64, &old, &row(other, 11, -5)).is_none());
            }
        }
    }
}
