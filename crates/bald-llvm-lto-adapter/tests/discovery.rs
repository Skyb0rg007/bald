//! Load actual LLVM while rejecting filename-only helper impostors.
use bald_llvm_lto_adapter::adapter::Options;
use bald_llvm_lto_core::Lib;
use bald_test_support_lto::{HELPER_FILE_NAME, audit::Toolchain};
use std::process::Command;

#[test]
fn capability_checks_reject_stale_and_incompatible_helpers() {
    // Exercise automatic search even when the validation runner pins a helper.
    // Isolate the environment in a child instead of mutating the test process.
    if std::env::var_os("BALD_LTO_ADAPTER").is_some() {
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "capability_checks_reject_stale_and_incompatible_helpers", "--nocapture"])
            .env_remove("BALD_LTO_ADAPTER")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let Some(toolchain) = Toolchain::discover() else {
        return;
    };
    let library = toolchain.library;
    let helper = toolchain.helper;
    let lib = Lib::open(&library).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("fake.c");
    let lib_dir = temp.path().join("lib");
    let bin_dir = temp.path().join("bin");
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake = lib_dir.join(HELPER_FILE_NAME);
    std::fs::write(&source, "int unrelated(void) { return 1; }").unwrap();
    let flags: &[&str] =
        if cfg!(windows) { &["-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry"] } else { &["-shared", "-fPIC"] };
    assert!(Command::new(&toolchain.clang).args(flags).arg(&source).arg("-o").arg(&fake).status().unwrap().success());
    let stale = temp.path().join("stale.so");
    #[cfg(unix)]
    std::os::unix::fs::symlink(temp.path().join("absent"), &stale).unwrap();
    for path in [fake.clone(), stale, temp.path().join("missing.so")] {
        let options = Options { helper: Some(path.clone()), ..Options::default() };
        assert!(options.helper(&library, lib.runtime()).is_err(), "{path:?}");
    }
    // An explicit override must load the intended usable helper, after failures.
    let options = Options { helper: Some(helper.clone()), ..Options::default() };
    assert_eq!(options.helper(&library, lib.runtime()).unwrap(), helper);
    // Default discovery must skip the unrelated library next to a real libLTO.
    #[cfg(unix)]
    {
        let linked = lib_dir.join(library.file_name().unwrap());
        std::os::unix::fs::symlink(&library, &linked).unwrap();
        let installed = bin_dir.join(HELPER_FILE_NAME);
        std::os::unix::fs::symlink(&helper, &installed).unwrap();
        let mut probed = Vec::new();
        let selected = Options::default()
            .discover(&linked, lib.runtime(), |path| {
                probed.push(path.to_owned());
                Ok(())
            })
            .unwrap();
        if selected == linked {
            // Source-built SDKs may embed a usable helper in libLTO itself.
            bald_llvm_lto_bridge::Compiler::open(&linked, lib.runtime()).unwrap();
        } else {
            assert!(probed.contains(&fake), "must reject the host's actual helper filename");
            assert_eq!(selected, lib_dir.join("../bin").join(HELPER_FILE_NAME));
        }
    }
}
