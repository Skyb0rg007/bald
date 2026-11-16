#![cfg(target_os = "linux")]
//! bfd decompresses a legacy `.zdebug_*` section only when it starts with
//! its "ZLIB" header, and keeps an empty or raw one as it is (LLD links it
//! too). bald took every `.zdebug_` name as compressed and failed the link.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn a_raw_zdebug_section_links() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "e.s",
        ".text\n.globl _start\n_start: ret\n.section .zdebug_empty,\"\",@progbits\n\
         .section .zdebug_raw,\"\",@progbits\n.byte 1, 2, 3, 4\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for personality in ["--personality=gnu", "--personality=lld"] {
        t.link_ok(&[personality]);
    }
}
