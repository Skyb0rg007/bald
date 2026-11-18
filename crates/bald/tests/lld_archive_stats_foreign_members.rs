#![cfg(target_os = "linux")]
//! lld's `--print-archive-stats` counts only the members it can load
//! (relocatable ELF and bitcode), and its warning about any other member
//! names the archive and the member separately. bald counted every member
//! and wrote `archive member 'lib.a(note.txt)'`.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn stats_skip_foreign_members() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("m.s", ".globl _start\n_start: call f\nret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let lib = t.obj("l.s", ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let other = t.obj("u.s", ".globl g\ng: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let note = t.path("note.txt");
    std::fs::write(&note, "hello\n").unwrap();
    let archive = t.path("libmix.a");
    let status = Command::new("ar").arg("rc").arg(&archive).arg(&lib).arg(&note).arg(&other).status().unwrap();
    assert!(status.success());
    let output = Command::new(bald_test_support_base::bald_executable())
        .current_dir(t.path("x").parent().unwrap())
        .args(["--personality=lld", "-o", "out", main.to_str().unwrap(), "libmix.a", "--print-archive-stats=-"])
        .output()
        .unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "members\textracted\tarchive\n2\t1\tlibmix.a\n");
    assert!(stderr.contains("libmix.a: archive member 'note.txt' is neither ET_REL nor LLVM bitcode"), "{stderr}");
}
