use bald_args_pe::PeArgs;

/// lld-link (`parsePDBAltPath`) matches `%_PDB%`/`%_EXT%` case-insensitively.
#[test]
fn a34_lldlinkopts_09_pdbaltpath_variables_are_case_insensitive() {
    let pe = PeArgs {
        lld_link: true,
        pdb: Some("x.pdb".into()),
        pdb_alt_path: Some("%_pdb%%_Ext%%other%".into()),
        ..PeArgs::default()
    };
    let mut warnings = Vec::new();
    bald_pe_option_warnings::collect(&[], &pe, false, &mut warnings);
    assert_eq!(
        warnings.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["only %_PDB% and %_EXT% supported in /pdbaltpath:, keeping %other% as literal"],
        "only the unknown variable is diagnosed"
    );
}
