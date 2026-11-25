#![cfg(target_os = "linux")]
//! `--orphan-handling=discard` discards what the script does not name, as
//! `/DISCARD/` does, so a reference into such a section is an error in GNU
//! ld. bald skipped the discarded-reference check unless the script had a
//! `/DISCARD/` description, and wrote code pointing at nothing.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn references_into_discarded_orphans_fail() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: mov mydata(%rip), %eax\nret\n.section .mydata,\"aw\"\n.globl mydata\nmydata: .long 1\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("s.ld");
    std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } }").unwrap();
    let script = script.to_str().unwrap();
    let (_, output) = t.link(&["--personality=gnu", "-T", script, "--orphan-handling=discard"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("`mydata' referenced in section `.text'"), "{stderr}");
    assert!(stderr.contains("defined in discarded section `.mydata'"), "{stderr}");
    t.link_ok(&["--personality=gnu", "-T", script]);
}
