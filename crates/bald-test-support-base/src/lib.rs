use std::path::{Path, PathBuf};

pub mod cross;
pub mod elf_core;
pub mod elf_libc;
pub mod elf_tools;
pub mod fs;
pub mod i386;
pub mod python;

/// Locate the `bald` binary Cargo builds alongside its integration tests.
pub fn bald_executable() -> PathBuf {
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_bald") {
        return path.into();
    }

    // Run directly, a test has no CARGO_BIN_EXE_bald. Its binary sits in
    // target/<profile>/deps, or target/<profile>/build/bald/<hash>/out with
    // Cargo's build directory: take the nearest enclosing `bald`.
    let test_executable = std::env::current_exe().expect("locate integration-test executable");
    let name = format!("bald{}", std::env::consts::EXE_SUFFIX);
    test_executable
        .ancestors()
        .skip(1)
        .map(|directory| directory.join(&name))
        .find(|candidate| candidate.is_file())
        .expect("bald is built next to its integration tests")
}
/// Run GNU ELF fixtures through Bald's named BFD driver.
pub fn bald_bfd_executable() -> PathBuf {
    static BIN: std::sync::OnceLock<(tempfile::TempDir, PathBuf)> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let dir = tempfile::tempdir().expect("BFD driver directory");
        let executable = bald_as(dir.path(), "ld.bfd");
        (dir, executable)
    })
    .1
    .clone()
}

pub fn stage_bfd_linker(binary: impl AsRef<Path>, linker: impl AsRef<Path>) -> std::io::Result<()> {
    bald_test_support_lld::stage_gcc_linker(binary.as_ref(), linker.as_ref())
}
pub mod bytes;

pub fn wait_child(child: &mut std::process::Child, timeout: std::time::Duration) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// `dir/name`, a link to bald, so Bald runs as the named driver.
pub fn bald_as(dir: &Path, name: &str) -> PathBuf {
    // Named as the system runs it: `ld.lld` becomes `ld.lld.exe` on Windows,
    // and a name already carrying the suffix keeps it once.
    let suffix = std::env::consts::EXE_SUFFIX;
    let link = dir.join(if name.ends_with(suffix) { name.to_owned() } else { format!("{name}{suffix}") });
    if !link.exists() {
        let binary = bald_executable();
        if name == "ld" && cfg!(unix) {
            stage_bfd_linker(binary, &link).unwrap();
        } else {
            fs::make_file_link(binary, &link).unwrap();
        }
    }
    link
}
