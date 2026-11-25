//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, "R_386_NONE"),
        (1, "R_386_32"),
        (11, "R_386_32PLT"),
        (12, "relocation type 12"),
        (14, "R_386_TLS_TPOFF"),
        (25, "relocation type 25"),
        (28, "R_386_TLS_LDM_32"),
        (29, "relocation type 29"),
        (43, "R_386_GOT32X"),
        (44, "relocation type 44"),
        (0x1_0000, "relocation type 65536"),
        (u32::MAX, "relocation type 4294967295"),
    ] {
        assert_eq!(bald_elf_i386::rtype_name(number), name, "number={number}");
    }
}
