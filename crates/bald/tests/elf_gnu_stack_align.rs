//! PT_GNU_STACK's p_align per personality and target.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The p_align of `image`'s PT_GNU_STACK.
fn stack_align(image: &Path) -> String {
    let segments = readelf_stdout(&["-lW"], image);
    let line = (segments.lines())
        .find(|line| line.trim_start().starts_with("GNU_STACK"))
        .unwrap_or_else(|| panic!("no GNU_STACK:\n{segments}"));
    line.split_whitespace().last().unwrap().to_owned()
}

/// Link `object` into `t`/`name` with `program` and `args`.
fn link(t: &TestDir, program: &Path, args: &[&str], object: &Path, name: &str) -> PathBuf {
    let image = t.path(name);
    let out = Command::new(program)
        .env("BALD_CACHE", "off")
        .args(args)
        .arg(object)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{program:?} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

fn has(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// GNU ld gives PT_GNU_STACK BFD's `elf_backend_stack_align`, 16 on every
/// target bald links but SH (8, not checked here: no SH binutils), and lld
/// gives 0. bald wrote 16 run as ld only for x86-64, and 0 everywhere else
/// (i386, AArch64, RISC-V): run as ld it now follows GNU ld, run as ld.lld
/// lld.
#[test]
fn gnu_stack_alignment_follows_each_personality() {
    if !has("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let t = TestDir::new();
    let ld_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
    let lld = reference_lld_path(Flavor::LdLld);
    let gnu = system_ld();
    // (clang target, emulation, GNU ld for it)
    let targets: [(&str, &str, Option<&str>); 4] = [
        ("x86_64-linux-gnu", "elf_x86_64", gnu),
        ("i386-linux-gnu", "elf_i386", gnu),
        (
            "aarch64-linux-gnu",
            "aarch64linux",
            Some("aarch64-linux-gnu-ld"),
        ),
        (
            "riscv64-linux-gnu",
            "elf64lriscv",
            Some("riscv64-linux-gnu-ld"),
        ),
    ];
    for (target, emulation, gnu) in targets {
        let object = clang_object(
            &t.path(&format!("{target}.s")),
            ".text\n.globl _start\n_start: nop\n.section .note.GNU-stack,\"\",%progbits\n",
            &["-target", target],
        );
        for kind in [&[][..], &["-pie"][..], &["-shared"][..]] {
            let args: Vec<&str> = ["-m", emulation]
                .into_iter()
                .chain(kind.iter().copied())
                .collect();
            let ours = link(&t, &bald_executable(), &args, &object, "bald");
            assert_eq!(stack_align(&ours), "0x10", "bald {target} {kind:?}");
            let ours = link(&t, &ld_lld, &args, &object, "bald-lld");
            assert_eq!(stack_align(&ours), "0", "bald as ld.lld {target} {kind:?}");
            let theirs = link(&t, &lld, &args, &object, "lld");
            assert_eq!(stack_align(&theirs), "0", "lld {target} {kind:?}");
            if let Some(gnu) = gnu.filter(|gnu| has(gnu)) {
                let theirs = link(&t, Path::new(gnu), &args, &object, "gnu");
                assert_eq!(stack_align(&theirs), "0x10", "{gnu} {target} {kind:?}");
            }
        }
    }
}
