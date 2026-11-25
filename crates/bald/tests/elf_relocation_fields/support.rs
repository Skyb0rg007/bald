//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::Command;
use std::process::Output;

pub(crate) fn link(input: &Path, output: &Path, flags: &[&str]) -> Output {
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .arg(input)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}

pub(crate) fn ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for cross ELF relocation tests");
        false
    }
}

pub(crate) fn records(image: &Path, what: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image).lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}

pub(crate) fn refused(out: Output, what: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "linked; expected a refusal ({what})");
    assert!(stderr.contains(what), "{stderr}");
}

pub(crate) fn success(out: Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
