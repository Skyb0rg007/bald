//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_ARM_NONE"),
        (2, "R_ARM_ABS32"),
        (40, "R_ARM_V4BX"),
        (138, "R_ARM_THM_BF18"),
        (139, "R_ARM_<139>"),
        (159, "R_ARM_<159>"),
        (160, "R_ARM_IRELATIVE"),
        (167, "R_ARM_TLS_IE32_FDPIC"),
        (168, "R_ARM_<168>"),
        (249, "R_ARM_RXPC25"),
        (255, "R_ARM_RBASE"),
        (256, "R_ARM_<256>"),
        (u32::MAX, "R_ARM_<4294967295>"),
    ] {
        assert_eq!(bald_elf_arm::names::rtype_name(number), name, "number={number}");
    }
}
