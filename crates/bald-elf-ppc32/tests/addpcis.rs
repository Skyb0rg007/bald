use bald_elf_ppc32::rel16dx_ha;

#[test]
fn gnu_addpcis_encoding_keeps_discontiguous_immediate_bits() {
    // GNU as addpcis r3, IMM, stripped of opcode and r3. Relocation HA
    // first rounds the full displacement when its signed low half borrows.
    for (value, expected) in [
        (0u64, 0),
        (0x10000, 1),
        (0x20000, 0x10000),
        (0x200000, 0x100000),
        (0x4000000, 0x400),
        (0x40000000, 0x4000),
        (0xffff_ffff_8000_0000, 0x8000),
        (0x7fff, 0),
        (0x8000, 1),
        (0xffff_ffff_ffff_8000, 0),
        (0xffff_ffff_ffff_7fff, 0x001f_ffc1),
    ] {
        assert_eq!(rel16dx_ha(value), expected, "{value:x}");
    }
}
