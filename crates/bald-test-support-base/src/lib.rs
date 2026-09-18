use std::path::PathBuf;

pub mod cross;
pub mod elf_core;
pub mod elf_libc;
pub mod elf_tools;
pub mod fs;
pub mod lto;
pub mod python;

/// Locate the `bald` binary Cargo builds alongside its integration tests.
pub fn bald_executable() -> PathBuf {
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_bald") {
        return path.into();
    }

    let test_executable = std::env::current_exe().expect("locate integration-test executable");
    let profile_dir = test_executable
        .parent()
        .and_then(|deps| deps.parent())
        .expect("integration-test executable lives in target/<profile>/deps");
    profile_dir.join(format!("bald{}", std::env::consts::EXE_SUFFIX))
}
