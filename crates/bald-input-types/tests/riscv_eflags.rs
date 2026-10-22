use bald_elf_types::Arch;
use bald_input_types::merge_riscv_eflags;

#[test]
fn unknown_riscv_eflags_bits_are_the_first_inputs() {
    // 0x4 is double-float, 0x1 RVC; 0x100 and 0x200 are undefined bits.
    let merged = merge_riscv_eflags(Arch::Riscv64, [0x104, 0x205]).unwrap();
    assert_eq!(merged, 0x105);
    assert!(merge_riscv_eflags(Arch::Riscv64, [0x104, 0x102]).is_err());
}
