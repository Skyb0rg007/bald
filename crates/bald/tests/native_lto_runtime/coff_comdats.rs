#[test]
fn native_lto_comdat_rules_match_emitted_coff() {
    bald_test_support_installed_lto::coff_comdats::check(std::path::Path::new(env!("CARGO_BIN_EXE_bald")));
}
