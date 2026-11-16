#![cfg(target_os = "linux")]
//! LLD's `--cref` lists symbols in the order the objects name them, each
//! with its definer first, and leaves out hidden, internal and undefined
//! names. bald's LLD personality sorted by name, as GNU ld does, and listed
//! those names too.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn lld_cross_reference_table_follows_input_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj(
        "a.s",
        ".globl _start, zeta, alpha, hid, intern\n.hidden hid\n.internal intern\n.weak wundef\n.text\n\
         _start: call zeta\n  call bfn\n  ret\nzeta: ret\nalpha: ret\nhid: ret\nintern: ret\n.data\n.quad wundef\n",
        &[],
    );
    let b = t.obj("b.s", ".globl bfn\n.text\nbfn: call alpha\n  ret\n", &[]);
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["--personality=lld", "a.o", "b.o", "--cref", "-o", "out"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let table = String::from_utf8_lossy(&output.stdout);
    let rows: Vec<String> = table
        .lines()
        .skip_while(|line| !line.starts_with("Symbol"))
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(rows, ["_start a.o", "zeta a.o", "alpha a.o", "b.o", "bfn b.o", "a.o"], "{table}");
    let _ = (a, b);
}
