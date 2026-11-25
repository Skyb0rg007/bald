//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// The part of an `objdump --ctf` dump for the child of `unit` (e.g. `b.c`).
pub(crate) fn child_part<'a>(dump: &'a str, unit: &str) -> &'a str {
    dump.split("CTF archive member:")
        .skip(1)
        .find(|part| part.lines().next().is_some_and(|line| line.trim_end().ends_with(&format!("/{unit}:"))))
        .unwrap_or("")
}

pub(crate) fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

pub(crate) fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

/// The shared parent dictionary's part of an `objdump --ctf` dump.
pub(crate) fn parent_part(dump: &str) -> &str {
    dump.split("CTF archive member:").next().unwrap_or("")
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

pub(crate) fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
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

pub(crate) fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}
