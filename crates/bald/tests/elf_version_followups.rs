//! Version definitions for an executable's `.symver` names, checked
//! against GNU ld and lld.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::{Command, Output};

fn link(t: &TestDir, lld: bool, flags: &[&str], inputs: &[&Path]) -> Output {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}

fn success(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    stderr
}

/// GNU ld defines the versions an executable's `.symver` names, with a base
/// record, when no script declares them; lld does not.
#[test]
fn executable_symver_versions_get_definitions_in_gnu_mode() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "e.s",
        ".text\n.globl _start, foo_old, foo_new\n_start: ret\nfoo_old: ret\nfoo_new: ret\n\
         .symver foo_old, foo@V1\n.symver foo_new, foo@@V2\n",
        &[],
    );
    for lld in [false, true] {
        success(&link(&t, lld, &["-pie", "-E"], &[&object]));
        let versions = readelf_stdout(&["-VW"], &t.path("image"));
        let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path("image"));
        if lld {
            assert!(!versions.contains("Version definition"), "{versions}");
        } else {
            assert!(versions.contains("Flags: BASE"), "{versions}");
            assert!(
                versions.contains("Name: V1") && versions.contains("Name: V2"),
                "{versions}"
            );
            assert!(
                dynsym.contains("foo@V1") && dynsym.contains("foo@@V2"),
                "{dynsym}"
            );
        }
    }
}
