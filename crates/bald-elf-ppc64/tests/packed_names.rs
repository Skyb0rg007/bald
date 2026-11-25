//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, Some("R_PPC64_NONE")),
        (1, Some("R_PPC64_ADDR32")),
        (17, Some("R_PPC64_GOT16_HA")),
        (18, None),
        (38, Some("R_PPC64_ADDR64")),
        (51, Some("R_PPC64_TOC")),
        (52, None),
        (107, Some("R_PPC64_TLSGD")),
        (116, Some("R_PPC64_REL24_NOTOC")),
        (117, None),
        (128, Some("R_PPC64_D34")),
        (150, Some("R_PPC64_GOT_TPREL_PCREL34")),
        (151, None),
        (247, Some("R_PPC64_JMP_IREL")),
        (252, Some("R_PPC64_REL16_HA")),
        (253, None),
        (0x1_0000, None),
        (u32::MAX, None),
    ] {
        assert_eq!(bald_elf_ppc64::rtype_name(number), name, "number={number}");
    }
}
