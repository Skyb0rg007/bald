//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_68K_NONE"),
        (1, "R_68K_32"),
        (22, "R_68K_RELATIVE"),
        (42, "R_68K_TLS_TPREL32"),
        (43, "R_68K_<43>"),
        (0x1_0000, "R_68K_<65536>"),
        (u32::MAX, "R_68K_<4294967295>"),
    ] {
        assert_eq!(bald_elf_m68k::rtype_name(number), name, "number={number}");
    }
}
