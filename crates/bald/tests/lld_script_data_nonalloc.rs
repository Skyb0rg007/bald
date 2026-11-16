#![cfg(target_os = "linux")]
//! LLD takes an output section's flags from its inputs; a `BYTE()` in a
//! description of non-allocated inputs leaves it non-allocated. bald's
//! LLD personality made it SHF_ALLOC, with an address and a LOAD of its own.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn data_commands_do_not_allocate_a_section_of_nonalloc_inputs() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n.text\n_start: ret\n.section .nonalloc,\"\",@progbits\n.byte 1\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("t.lds");
    std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text) } .nonalloc : { *(.nonalloc) BYTE(0x5a) } }")
        .unwrap();
    let exe = t.link_ok(&["--personality=lld", "-T", script.to_str().unwrap()]);
    let sections = readelf_stdout(&["-SW"], &exe);
    let line = sections.lines().find(|line| line.contains(" .nonalloc ")).unwrap_or_else(|| panic!("{sections}"));
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    assert_eq!(fields[2], "0000000000000000", "{line}");
    assert!(!fields[6].contains('A'), "{line}");
}
