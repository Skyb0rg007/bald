#![cfg(target_os = "linux")]
//! LLD gives an orphan the previous section's memory region, so an orphan
//! after `.text : { ... } > ram` starts no LOAD of its own. bald's LLD
//! personality counted one, and SIZEOF_HEADERS grew by a header.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn an_orphan_after_a_region_section_starts_no_load() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n.text\n_start: ret\n.section .text.hot,\"ax\"\nret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("t.lds");
    let hdr = |text: &str| {
        std::fs::write(&script, text).unwrap();
        let exe = t.link_ok(&["--personality=lld", "-T", script.to_str().unwrap()]);
        let symbols = readelf_stdout(&["-sW"], &exe);
        let line = symbols.lines().find(|line| line.ends_with(" hdr")).unwrap().to_owned();
        u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
    };
    let plain = hdr("SECTIONS { . = 0x400000; .text : { *(.text) } hdr = SIZEOF_HEADERS; }\n");
    let region = hdr(
        "MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 1M }\nSECTIONS { .text : { *(.text) } > ram  hdr = SIZEOF_HEADERS; }\n",
    );
    assert_eq!(region, plain);
}
