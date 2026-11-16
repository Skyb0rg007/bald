#![cfg(target_os = "linux")]
//! GNU ld moves `.` to a removed output section's address, and an empty
//! section it then strips leaves `.` there. bald let the stripped section
//! resume the counter from before the removed one, so the next section
//! landed 0xf0 bytes early.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn a_stripped_section_after_a_removed_one_keeps_its_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.text\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n\
         .section .mydata,\"aw\"\n.quad 1\n.section .e1,\"aw\"\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("link.t");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text) }\n  .vec 0x400100 : { *(.vec) }\n  .e : { *(.e1) }\n\
         \x20 . = ALIGN(16);\n  .mydata : { *(.mydata) }\n  .junk : { *(.data) *(.bss) *(.rela*) *(.got*) *(.iplt) *(.igot*) }\n}\n",
    )
    .unwrap();
    let exe = t.link_ok(&["--personality=gnu", "-static", "-T", script.to_str().unwrap()]);
    let sections = readelf_stdout(&["-SW"], &exe);
    let line = sections.lines().find(|line| line.contains(" .mydata ")).unwrap_or_else(|| panic!("{sections}"));
    assert!(line.contains("0000000000400100"), "{sections}");
}
