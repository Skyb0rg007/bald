//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_390_NONE"),
        (1, "R_390_8"),
        (22, "R_390_64"),
        (61, "R_390_IRELATIVE"),
        (65, "R_390_PLT24DBL"),
        (66, "R_390_<66>"),
        (0x1_0000, "R_390_<65536>"),
        (u32::MAX, "R_390_<4294967295>"),
    ] {
        assert_eq!(bald_elf_s390x::rtype_name(number), name, "number={number}");
    }
}
