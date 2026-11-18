#![cfg(target_os = "linux")]
//! `ALIGN(256) SUBALIGN(4)` on an output section: SUBALIGN governs the
//! inputs, and GNU ld still aligns the section itself to 256. GNU-mode bald
//! dropped the explicit ALIGN whenever SUBALIGN was present.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::sym_addr;

#[test]
fn explicit_align_survives_subalign() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.data\n.long 1\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let script = t.path("s.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x1000 : { *(.text*) } .d3 : ALIGN(256) SUBALIGN(4) { *(.data*) } \
         start = ADDR(.d3); x = ALIGNOF(.d3); }",
    )
    .unwrap();
    let exe = t.link_ok(&["--personality=gnu", "-T", script.to_str().unwrap()]);
    assert_eq!(sym_addr(&exe, "start"), 0x1100);
    assert_eq!(sym_addr(&exe, "x"), 0x100);
}
