#![cfg(target_os = "linux")]
//! Merged strings packed into `.rodata` beside a 16-byte-aligned constant
//! need no 16-byte holes between them. bald aligned every merge shard's
//! region to the output section's largest alignment, so `.rodata` grew by
//! up to 15 bytes per string shard (0x34 bytes where GNU ld needs 0x14).
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn merged_strings_are_not_padded_to_a_constants_alignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "p1.s",
        ".globl _start\n.text\n_start: ret\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"abc\"\n.asciz \"x\"\n.asciz \"defg\"\n\
         .section .rodata.cst4,\"aM\",@progbits,4\n.p2align 4\n.long 5\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for personality in ["--personality=gnu", "--personality=lld"] {
        let exe = t.link_ok(&[personality]);
        let sections = readelf_stdout(&["-SW"], &exe);
        let line = sections.lines().find(|line| line.contains(" .rodata ")).unwrap_or_else(|| panic!("{sections}"));
        let size = line.split_whitespace().skip_while(|f| *f != ".rodata").nth(4).unwrap();
        assert!(u64::from_str_radix(size, 16).unwrap() <= 0x14, "{personality}: {line}");
    }
}
