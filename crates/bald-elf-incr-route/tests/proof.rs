use bald_binary_read::endian::{ByteOrder, Le};
use bald_elf_incr_route::equivalent;
use bald_elf_types::{Arch, R_X86_64_GOTPCREL, R_X86_64_PC32, R_X86_64_PLT32};
fn row(kind: u32) -> [u8; 24] {
    let mut row = [0; 24];
    Le::put_at::<u32>(&mut row, 8, kind);
    Le::put_at(&mut row, 12, 7u32);
    Le::put_at(&mut row, 16, -4i64);
    row
}
#[test]
fn only_same_symbol_addend_and_exact_scalar_routes_can_request_a_proof() {
    let old = row(R_X86_64_PC32);
    let mut new = row(R_X86_64_PLT32);
    assert!(equivalent(Arch::X86_64, &old, &new));
    assert!(equivalent(Arch::X86_64, &new, &old));
    new[0] = 12;
    assert!(equivalent(Arch::X86_64, &old, &new));
    assert!(!equivalent(Arch::Aarch64, &old, &new));
    assert!(!equivalent(Arch::X86_64, &old, &old));
    assert!(!equivalent(Arch::X86_64, &old, &row(R_X86_64_GOTPCREL)));
    for at in 12..24 {
        let mut bad = new;
        bad[at] ^= 1;
        assert!(!equivalent(Arch::X86_64, &old, &bad));
    }
}
