#![cfg(target_os = "linux")]
//! GNU ld creates an output section whose body assigns or fills before it
//! places orphans; empty, it has no flags then, so no orphan follows it.
//! bald gave an empty `.rodata : { r = .; }` the read-only hold flags and
//! put an orphan `.bss.a` after it, in the middle of the image, where the
//! NOBITS section took file space.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn an_orphan_does_not_follow_an_empty_section_that_assigns() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.text\n_start: ret\n.section foo,\"aw\"\n.byte 1\n.data\n.byte 2\n\
         .section .bss.a,\"aw\",@nobits\n.zero 4\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for body in ["r = .;", "FILL(0x90)", "PROVIDE_HIDDEN(r = .);"] {
        let script = t.path("link.t");
        std::fs::write(
            &script,
            format!(
                "SECTIONS {{\n  . = 0x400000;\n  .text : {{ *(.text) }}\n  .rodata : {{ {body} }}\n\
                 \x20 .custom : {{ *(foo) }}\n  .data : {{ *(.data) }}\n}}\n"
            ),
        )
        .unwrap();
        let exe = t.link_ok(&["--personality=gnu", "-static", "-T", script.to_str().unwrap()]);
        let sections = readelf_stdout(&["-SW"], &exe);
        let order: Vec<&str> = sections
            .lines()
            .filter_map(|line| line.split(']').nth(1)?.split_whitespace().next())
            .filter(|name| [".text", ".custom", ".data", ".bss.a"].contains(name))
            .collect();
        assert_eq!(order, [".text", ".custom", ".data", ".bss.a"], "{body}:\n{sections}");
    }
}
