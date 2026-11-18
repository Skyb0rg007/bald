#![cfg(target_os = "linux")]
//! `--print-gc-sections` names collected sections, not the relocation
//! sections that go with them: neither GNU ld nor lld lists `.rela.*`.
//! bald listed the relocations of every collected COMDAT member, which in
//! a static C++ link meant hundreds of extra lines.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn relocation_sections_are_not_reported() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n.section .text._start,\"ax\",@progbits\n_start: ret\n\
         .section .data.g,\"awG\",@progbits,g,comdat\n.globl g\ng: .quad _start\n\
         .section .data.h,\"aw\",@progbits\nh: .quad _start\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for personality in ["--personality=lld", "--personality=gnu"] {
        let (_, output) = t.link(&[personality, "--gc-sections", "--print-gc-sections"]);
        assert!(output.status.success());
        let report = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(report.contains(".data.g"), "{personality}: {report}");
        assert!(!report.contains(".rela"), "{personality}: {report}");
    }
}
