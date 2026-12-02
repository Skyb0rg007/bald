#![cfg(target_os = "linux")]
//! `ALIGNOF(NEXT_SECTION)` is GNU ld's, and its default scripts use it.
//! LLD 23 rejects it ("undefined section NEXT_SECTION"); bald's ld.lld
//! personality evaluates it as its GNU one does.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::sym_addr;
use std::process::Command;

#[test]
fn both_personalities_align_dot_to_the_next_section() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("next.s", ".text\n.globl _start\n_start: ret\n.section .d,\"aw\"\n.p2align 6\n.quad 1\n", &[]);
    let script = t.path("next.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x10001; .text : { *(.text) } . = ALIGN(ALIGNOF(NEXT_SECTION)); x = .; .d : { *(.d) } }",
    )
    .unwrap();
    for personality in ["ld", "ld.lld"] {
        let driver = t.path(personality);
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &driver).unwrap();
        let image = t.path(&format!("{personality}.out"));
        output_ok(
            Command::new(&driver).env("BALD_CACHE", "0").arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
            personality,
        );
        assert_eq!(sym_addr(&image, "x"), 0x10040, "{personality}");
    }
}
