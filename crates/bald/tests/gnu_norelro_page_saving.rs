#![cfg(target_os = "linux")]
//! Without RELRO, GNU ld places the data segment to save a page
//! (`lang_size_segment`) whenever `-z norelro` is in effect. bald skipped
//! that whenever a RELRO-type section (`.got`, `.init_array`, ...) existed,
//! so the RW LOAD started mid-page at a different address.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn norelro_data_segment_saves_a_page_beside_a_got() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.zero 2000\n.section .got,\"aw\"\n.zero 2000\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let exe = t.link_ok(&["--personality=gnu", "-z", "norelro", "-z", "noseparate-code"]);
    let headers = readelf_stdout(&["-lW"], &exe);
    let rw = headers
        .lines()
        .find(|line| line.contains("LOAD") && line.contains("RW"))
        .unwrap_or_else(|| panic!("{headers}"));
    assert!(rw.contains("0x0000000000401000"), "{headers}");
}
