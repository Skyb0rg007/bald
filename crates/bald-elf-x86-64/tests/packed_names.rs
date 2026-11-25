//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_X86_64_NONE"),
        (1, "R_X86_64_64"),
        (4, "R_X86_64_PLT32"),
        (9, "R_X86_64_GOTPCREL"),
        (24, "R_X86_64_PC64"),
        (35, "R_X86_64_TLSDESC_CALL"),
        (41, "R_X86_64_GOTPCRELX"),
        (51, "R_X86_64_CODE_6_GOTPC32_TLSDESC"),
        (52, "R_X86_64_<52>"),
        (0x1_0000, "R_X86_64_<65536>"),
        (u32::MAX, "R_X86_64_<4294967295>"),
    ] {
        assert_eq!(bald_elf_x86_64::rtype_name(number), name, "number={number}");
    }
}
