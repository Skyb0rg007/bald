//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_SPARC_NONE"),
        (3, "R_SPARC_32"),
        (32, "R_SPARC_64"),
        (87, "R_SPARC_SIZE64"),
        (88, "R_SPARC_WDISP10"),
        (89, "R_SPARC_<89>"),
        (248, "R_SPARC_JMP_IREL"),
        (249, "R_SPARC_IRELATIVE"),
        (250, "R_SPARC_<250>"),
        // Only the low byte names the type; the rest is R_SPARC_OLO10's addend.
        (256, "R_SPARC_NONE"),
        (299, "R_SPARC_7"),
        (0xffff, "R_SPARC_<255>"),
        (0x1_0000, "R_SPARC_NONE"),
    ] {
        assert_eq!(bald_elf_sparc64::rtype_name(number), name, "number={number}");
    }
}
