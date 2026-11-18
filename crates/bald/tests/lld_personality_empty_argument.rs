#![cfg(target_os = "linux")]
//! ld.lld skips an empty command-line argument (`gcc -Wl,` passes one);
//! GNU ld looks for a file with an empty name and fails. Under
//! `--personality=lld` bald failed like GNU ld.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn empty_arguments_are_skipped_in_lld_mode() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    t.link_ok(&["--personality=lld", ""]);
    let (_, output) = t.link(&["--personality=gnu", ""]);
    assert!(!output.status.success());
}
