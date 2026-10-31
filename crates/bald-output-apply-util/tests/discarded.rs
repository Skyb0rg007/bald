use bald_elf_types::{
    Arch, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_64, R_X86_64_PC8, R_X86_64_PC16,
    R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, R_X86_64_SIZE64,
};
#[test]
fn gnu_clears_fields_independently_of_the_relocation_expression() {
    for (rtype, width) in [
        (R_X86_64_8, 1),
        (R_X86_64_PC8, 1),
        (R_X86_64_16, 2),
        (R_X86_64_PC16, 2),
        (R_X86_64_32, 4),
        (R_X86_64_PC32, 4),
        (R_X86_64_PLT32, 4),
        (R_X86_64_64, 8),
        (R_X86_64_PC64, 8),
        (R_X86_64_SIZE64, 8),
    ] {
        let mut bytes = [0x55; 12];
        assert!(
            bald_output_apply_util::discarded_field(Arch::X86_64, false, rtype, &mut bytes, 1, 1)
                .unwrap()
        );
        assert_eq!(bytes[0], 0x55);
        assert_eq!(&bytes[1..1 + width], &1u64.to_le_bytes()[..width]);
        assert_eq!(bytes[1 + width], 0x55);
    }
}
