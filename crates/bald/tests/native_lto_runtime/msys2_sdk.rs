#![cfg(all(windows, feature = "lto"))]

#[test]
fn msys2_sdk_embeds_a_helper_that_links_without_development_tools() {
    let bald = std::env::var_os("BALD_TEST_INSTALLED_BALD").unwrap_or_else(|| env!("CARGO_BIN_EXE_bald").into());
    bald_test_support_installed_lto::msys2_sdk::check(std::path::Path::new(&bald));
}
