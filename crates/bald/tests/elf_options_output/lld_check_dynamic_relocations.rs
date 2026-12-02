#![cfg(target_os = "linux")]
//! LLD 23 accepts `--[no-]check-dynamic-relocations` (hidden from its
//! `--help`).
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn the_option_is_accepted_in_lld_mode() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for option in ["--check-dynamic-relocations", "--no-check-dynamic-relocations"] {
        t.link_ok(&["-flavor", "ld.lld", "-pie", option]);
    }
    let (_, output) = t.link(&["-flavor", "ld.bfd", "--check-dynamic-relocations"]);
    assert!(!output.status.success());
}
