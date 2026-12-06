use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let bald = PathBuf::from(std::env::args_os().nth(1).expect("pass the installed Bald executable")).canonicalize()?;
    #[cfg(windows)]
    bald_test_support_installed_lto::msys2_sdk::check(&bald);

    // The API and COMDAT checks build helper DLLs beside the linker. Keep the
    // installation pristine for the runtime-only SDK check and subsequent use.
    let stage = tempfile::tempdir()?;
    let staged = stage.path().join(bald.file_name().expect("installed executable has a file name"));
    std::fs::copy(&bald, &staged)?;
    bald_test_support_installed_lto::liblto_c_api::check(&staged);
    bald_test_support_installed_lto::coff_comdats::check(&staged);
    Ok(())
}
