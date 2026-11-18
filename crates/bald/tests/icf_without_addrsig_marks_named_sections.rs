#![cfg(target_os = "linux")]
//! An object without an `.llvm_addrsig` table (GCC's, or assembler output)
//! makes significant only the sections its symbols name, as lld's
//! findKeepUniqueSections does. bald marked every section of such a file,
//! so `--icf=safe` folded none of its symbol-less read-only sections.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn unnamed_sections_of_addrsig_less_objects_fold() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "v.s",
        ".globl _start\n_start: ret\n\
         .section .rodata.x,\"a\",@progbits\n.quad 7\n.section .rodata.y,\"a\",@progbits\n.quad 7\n\
         .section .rodata.named,\"a\",@progbits\nnamed: .quad 7\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let (_, output) = t.link(&["--personality=lld", "--icf=safe", "--print-icf-sections"]);
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(report.contains("removing identical section"), "{report}");
    assert!(!report.contains("rodata.named"), "{report}");
}
