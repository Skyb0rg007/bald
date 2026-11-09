//! Audit 34 (LLDLINKOPTS): lld-link option diagnostics.
use bald_args_pe::PeArgs;

/// Severity: wrong-output (spurious diagnostic).
/// Reference: lld-link 23 (`Driver.cpp` `parsePDBAltPath`) compares the
/// `/pdbaltpath:` variables with `equals_insensitive("%_PDB%")` /
/// `("%_EXT%")`, substitutes `%_pdb%` and `%_ext%` and warns only for other
/// names. Repro: `lld-link a.obj /debug /pdb:x.pdb /pdbaltpath:%_pdb%`: LLD 23
/// links silently with PDBFileName `x.pdb`; bald writes `x.pdb` too but warns
/// "only %_PDB% and %_EXT% supported in /pdbaltpath:, keeping %_pdb% as
/// literal". Offender: bald-pe-option-warnings `collect` (case-sensitive
/// `matches!`).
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
        warnings,
        ["only %_PDB% and %_EXT% supported in /pdbaltpath:, keeping %other% as literal"],
        "only the unknown variable is diagnosed"
    );
}
