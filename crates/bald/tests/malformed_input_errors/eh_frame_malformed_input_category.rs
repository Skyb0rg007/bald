#![cfg(target_os = "linux")]
//! An FDE whose CIE says its pc_begin is omitted (pointer encoding 0xff) is
//! a malformed input. bald reported it as `error[internal-invariant]`,
//! blaming itself rather than the object.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn omitted_pc_begin_is_not_an_internal_error() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "e.s",
        ".globl _start\n_start: ret\n.section .eh_frame,\"a\",@progbits\ncie:\n.long cie_end - cie_start\n\
         cie_start:\n.long 0\n.byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.uleb128 16\n.uleb128 1\n\
         .byte 0xff\n.balign 4\ncie_end:\n.long fde_end - fde_start\nfde_start:\n.long fde_start - cie\n\
         .long 0\n.long 1\n.uleb128 0\n.balign 4\nfde_end:\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let (_, output) = t.link(&["--personality=gnu"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("internal-invariant"), "{stderr}");
    if !output.status.success() {
        assert!(stderr.contains("error[malformed-input]"), "{stderr}");
    }
}
