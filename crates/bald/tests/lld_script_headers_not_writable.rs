#![cfg(target_os = "linux")]
//! LLD maps the ELF and program headers in a read-only LOAD, and a first
//! section whose permissions break from it (here writable `.data`) starts
//! a LOAD of its own. bald's LLD personality merged the headers into the
//! writable LOAD, mapping them RW.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn headers_stay_read_only_before_a_writable_first_section() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("t.lds");
    std::fs::write(&script, "SECTIONS { . = 0x200000 + SIZEOF_HEADERS; .data : { *(.data) } .text : { *(.text) } }")
        .unwrap();
    for extra in [None, Some("--no-rosegment")] {
        let mut args = vec!["--personality=lld", "-T", script.to_str().unwrap()];
        args.extend(extra);
        let exe = t.link_ok(&args);
        let headers = readelf_stdout(&["-lW"], &exe);
        let first = headers.lines().find(|line| line.trim_start().starts_with("LOAD")).unwrap();
        assert!(first.contains("0x000000 ") && first.trim_end().ends_with("R   0x1000"), "{extra:?}:\n{headers}");
    }
}
