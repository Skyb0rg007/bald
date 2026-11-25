//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

pub(crate) fn bald_lld(dir: &Path) -> PathBuf {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O1 -fPIE`
/// plus `flags`.
pub(crate) fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIE"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

pub(crate) fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// Build `lib<stem>.so` (soname `lib<stem>.so`) from `source` with the
/// reference LLD.
pub(crate) fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

pub(crate) fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}
