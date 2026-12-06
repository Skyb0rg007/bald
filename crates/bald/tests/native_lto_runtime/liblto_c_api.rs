#[test]
fn capi_optimizes_full_and_thin_lto_but_cannot_express_native_comdat_winners() {
    bald_test_support_installed_lto::liblto_c_api::check(std::path::Path::new(env!("CARGO_BIN_EXE_bald")));
}
