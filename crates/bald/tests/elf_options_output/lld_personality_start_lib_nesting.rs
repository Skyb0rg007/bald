#![cfg(target_os = "linux")]
//! `--personality=lld` follows ld.lld, which rejects a nested `--start-lib`,
//! a stray `--end-lib`, and `--start-lib` inside `--start-group`. bald
//! reported these only when invoked as `ld.lld`.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn unbalanced_lib_brackets_fail() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("m.s", ".globl _start\n_start: call f\nret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let lib = t.obj("l.s", ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let (main, lib) = (main.to_str().unwrap(), lib.to_str().unwrap());
    for (args, error) in [
        (&["--start-lib", lib, "--start-lib", "--end-lib"][..], "nested --start-lib"),
        (&[lib, "--end-lib"][..], "stray --end-lib"),
        (
            &["--start-group", "--start-lib", lib, "--end-lib", "--end-group"][..],
            "may not nest --start-lib in --start-group",
        ),
    ] {
        let output = std::process::Command::new(bald_test_support_base::bald_executable())
            .args(["--personality=lld", "-o", t.path("out").to_str().unwrap(), main])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains(error), "{args:?}: {stderr}");
    }
}
