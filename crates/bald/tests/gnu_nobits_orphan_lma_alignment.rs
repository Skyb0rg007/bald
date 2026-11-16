#![cfg(target_os = "linux")]
//! GNU ld rounds an orphan's inherited load address up to its alignment,
//! NOBITS orphans included. bald skipped the rounding for every NOBITS
//! orphan, an exception meant only for default-owned tails after INSERT.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn a_nobits_orphan_load_address_is_aligned() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.text\n_start: mov $60,%eax; xor %edi,%edi; syscall\n.data\n.quad 1\n\
         .section .bss.c,\"aw\",@nobits\n.p2align 5\n.zero 64\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("t.ld");
    std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text) } .data : AT(0x600010) { *(.data) } }\n")
        .unwrap();
    let exe = t.link_ok(&["--personality=gnu", "-static", "-T", script.to_str().unwrap()]);
    let headers = readelf_stdout(&["-lW"], &exe);
    let load = headers.lines().filter(|line| line.contains("LOAD")).last().unwrap();
    let paddr = u64::from_str_radix(load.split_whitespace().nth(3).unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_eq!(paddr % 32, 0, "{headers}");
}
