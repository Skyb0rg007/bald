#![cfg(target_os = "linux")]
//! `-Tbss` with no `.bss` output places the section GNU ld lays out after
//! `.bss`. bald took the first section at or past `.bss` in GNU's rank,
//! which was `.lrodata`, placed ahead of the text: the whole image moved
//! to the `.bss` address, and with `-Tdata` too the link failed.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

fn address(sections: &str, name: &str) -> u64 {
    let line =
        sections.lines().find(|line| line.contains(&format!(" {name} "))).unwrap_or_else(|| panic!("{sections}"));
    let field = line.split_whitespace().skip_while(|field| *field != name).nth(2).unwrap();
    u64::from_str_radix(field, 16).unwrap()
}

#[test]
fn a_bss_start_without_bss_leaves_text_and_data_in_place() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "l.s",
        ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n.section .lrodata,\"al\"\n.quad 5\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let exe = t.link_ok(&["--personality=gnu", "-Tbss=0xa00000"]);
    let sections = readelf_stdout(&["-SW"], &exe);
    assert!(address(&sections, ".text") < 0xa00000, "{sections}");
    assert!(address(&sections, ".data") < 0xa00000, "{sections}");
    let exe = t.link_ok(&["--personality=gnu", "-Tbss=0xa00000", "-Tdata=0x900000"]);
    let sections = readelf_stdout(&["-SW"], &exe);
    assert_eq!(address(&sections, ".data"), 0x900000, "{sections}");
    assert!(address(&sections, ".text") < 0x900000, "{sections}");
}
