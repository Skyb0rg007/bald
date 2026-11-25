//! Relocation names for diagnostics: dense and sparse numbers, holes, and
//! numbers past the table.

#[test]
fn relocation_names_cover_dense_sparse_and_unknown_numbers() {
    for (number, name) in [
        (0, Some("R_PPC_NONE")),
        (1, Some("R_PPC_ADDR32")),
        (37, Some("R_PPC_ADDR30")),
        (38, None),
        (67, Some("R_PPC_TLS")),
        (96, Some("R_PPC_TLSLD")),
        (97, None),
        (120, Some("R_PPC_PLTCALL")),
        (121, None),
        (246, Some("R_PPC_REL16DX_HA")),
        (247, None),
        (248, Some("R_PPC_IRELATIVE")),
        (252, Some("R_PPC_REL16_HA")),
        (253, None),
        (0x1_0000, None),
        (u32::MAX, None),
    ] {
        assert_eq!(bald_elf_ppc32::rtype_name(number), name, "number={number}");
    }
}
