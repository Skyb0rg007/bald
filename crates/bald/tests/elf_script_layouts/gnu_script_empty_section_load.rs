#![cfg(target_os = "linux")]
//! GNU ld maps every allocated section its section table keeps to a
//! segment, empty ones too: an empty `.bss` a script keeps on a page of
//! its own gets a LOAD, which counts in `SIZEOF_HEADERS`. bald left empty
//! sections out, so the image had one header fewer and every address
//! after the headers moved by 0x38 (one header).
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn a_kept_empty_section_gets_its_own_load() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".globl _start\n.text\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let script = t.path("link.t");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n  . = ALIGN(0x1000);\n\
         \x20 .bss : { __bss_start = .; *(.bss) . = ALIGN(8); __bss_end = .; }\n}\n",
    )
    .unwrap();
    let exe = t.link_ok(&["--personality=gnu", "-static", "-T", script.to_str().unwrap()]);
    let headers = readelf_stdout(&["-lW"], &exe);
    let loads: Vec<&str> = headers.lines().filter(|line| line.trim_start().starts_with("LOAD")).collect();
    assert_eq!(loads.len(), 3, "{headers}");
    assert!(loads[2].contains("0x0000000000401000") && loads[2].contains("RW"), "{headers}");
    assert!(loads[1].contains(" R E "), "{headers}");
    let symbols = readelf_stdout(&["-sW"], &exe);
    assert!(symbols.lines().any(|line| line.contains("0000000000400120") && line.ends_with(" _start")), "{symbols}");
}
