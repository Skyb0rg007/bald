#![cfg(unix)]
use bald_test_support_base::elf_tools::readelf;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

#[test]
fn isolated_readelf_selection() {
    // A subprocess gives each PATH its own OnceLock without mutating the
    // environment of concurrently running tests.
    if let Ok(expected) = std::env::var("BALD_TEST_READELF_EXPECTED") {
        assert_eq!(readelf(), expected);
        return;
    }
    for (tools, expected) in [
        (vec!["readelf", "greadelf", "llvm-readelf"], "readelf"),
        (vec!["greadelf", "llvm-readelf"], "greadelf"),
        (vec!["llvm-readelf"], "llvm-readelf"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for tool in tools {
            let file = directory.path().join(tool);
            std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "isolated_readelf_selection", "--nocapture"])
            .env("PATH", directory.path())
            .env("BALD_TEST_READELF_EXPECTED", expected)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
}
