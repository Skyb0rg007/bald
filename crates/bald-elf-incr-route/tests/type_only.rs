use bald_elf_incr_route::type_only;
use bald_elf_types::{Arch, R_X86_64_GOTPCREL, R_X86_64_PC32, R_X86_64_PLT32};
fn row(kind: u32) -> [u8; 24] {
    let mut row = [0; 24];
    row[..8].copy_from_slice(&5u64.to_le_bytes());
    row[8..12].copy_from_slice(&kind.to_le_bytes());
    row[12..16].copy_from_slice(&7u32.to_le_bytes());
    row[16..].copy_from_slice(&(-4i64).to_le_bytes());
    row
}
#[test]
fn only_exact_scalar_records_can_defer_a_kind_change() {
    let old = row(R_X86_64_PLT32);
    let new = row(R_X86_64_PC32);
    assert_eq!(
        type_only(Arch::X86_64, &old, &new),
        Some(vec![(0, R_X86_64_PC32)])
    );
    assert!(type_only(Arch::Aarch64, &old, &new).is_none());
    for at in [0, 12, 16] {
        let mut bad = new;
        bad[at] ^= 1;
        assert!(type_only(Arch::X86_64, &old, &bad).is_none());
    }
    let mut mixed = old.to_vec();
    mixed.extend_from_slice(&row(R_X86_64_GOTPCREL));
    let mut changed = new.to_vec();
    changed.extend_from_slice(&row(R_X86_64_GOTPCREL));
    assert!(type_only(Arch::X86_64, &mixed, &changed).is_none());
    assert!(type_only(Arch::X86_64, &old[..23], &new[..23]).is_none());
    assert!(type_only(Arch::X86_64, &old, &old).is_none());
}
