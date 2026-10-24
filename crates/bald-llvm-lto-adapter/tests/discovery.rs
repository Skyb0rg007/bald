//! Load actual LLVM while rejecting filename-only helper impostors.
use bald_llvm_lto_adapter::adapter::Options;
use bald_llvm_lto_core::Lib;
use std::path::PathBuf;
use std::process::Command;

#[test]
#[ignore = "requires BALD_TEST_LTO_LIBRARY and BALD_TEST_LTO_ADAPTER"]
fn capability_checks_reject_stale_and_incompatible_helpers() {
    let library = PathBuf::from(std::env::var_os("BALD_TEST_LTO_LIBRARY").unwrap());
    let helper = PathBuf::from(std::env::var_os("BALD_TEST_LTO_ADAPTER").unwrap());
    let lib = Lib::open(&library).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("fake.c");
    let fake = temp.path().join("libbald-lto.so");
    std::fs::write(&source, "int unrelated(void) { return 1; }").unwrap();
    assert!(Command::new("cc")
        .args(["-shared", "-fPIC"])
        .arg(&source)
        .arg("-o")
        .arg(&fake)
        .status()
        .unwrap()
        .success());
    let stale = temp.path().join("stale.so");
    #[cfg(unix)]
    std::os::unix::fs::symlink(temp.path().join("absent"), &stale).unwrap();
    for path in [fake, stale, temp.path().join("missing.so")] {
        let options = Options {
            helper: Some(path.clone()),
            ..Options::default()
        };
        assert!(options.helper(&library, lib.runtime()).is_err(), "{path:?}");
    }
    // An explicit override must load the intended usable helper, after failures.
    let options = Options {
        helper: Some(helper.clone()),
        ..Options::default()
    };
    assert_eq!(options.helper(&library, lib.runtime()).unwrap(), helper);
    // Default discovery must skip the unrelated library next to a real libLTO.
    let linked = temp.path().join("libLTO.so.22");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&library, &linked).unwrap();
    let selected = Options::default().helper(&linked, lib.runtime()).unwrap();
    assert!(selected.is_file());
}
