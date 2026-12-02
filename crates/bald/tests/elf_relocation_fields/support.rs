//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::{bald_as, bald_bfd_executable};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::Path;
use std::process::Command;
use std::process::Output;

pub(crate) fn link(input: &Path, output: &Path, flags: &[&str]) -> Output {
    let mut command = Command::new(bald_bfd_executable());
    let flags = bald_test_support_lld::take_elf_flavor(&mut command, flags);
    command
        .env("BALD_CACHE", "0")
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

/// Select GNU or LLD explicitly, independent of the default or inherited environment.
pub(crate) fn link_as(t: &TestDir, lld: bool, image: &Path, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld { bald_as(t.dir.path(), "ld.lld") } else { bald_bfd_executable() };
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-flavor", if lld { "ld.lld" } else { "ld.bfd" }])
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(inputs)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}

pub(crate) fn link_assembly(t: &AsmLinks, target: &str, source: &str, flags: &[&str]) -> Output {
    let object = t.obj_for("input", target, &[], source);
    t.link(&t.bald("ld.bfd"), &[&["--threads=1"], flags, &[object.as_str()]].concat())
}

pub(crate) fn assembly_image(t: &AsmLinks, target: &str, source: &str, flags: &[&str]) -> Image {
    success(link_assembly(t, target, source, flags));
    Image::read(&t.path("out"))
}
