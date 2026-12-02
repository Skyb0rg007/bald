#![cfg(target_os = "linux")]
//! OVERLAY members placed in one `PHDRS` LOAD got the same file offset in
//! LLD mode, so the later member's bytes overwrote the earlier one's (and
//! sometimes an internal "overlapping output ranges" error fired instead).
//! lld rejects the layout: "section .ov1 file range overlaps with .ov2".
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn overlapping_file_ranges_are_rejected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: ret\n.section .fast,\"ax\"\n.quad 1\n.section .mydata,\"aw\"\n.quad 2, 3\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("s.ld");
    std::fs::write(
        &script,
        "PHDRS { hdr PT_LOAD FILEHDR PHDRS; }\nSECTIONS { . = 0x400000 + SIZEOF_HEADERS;\n\
         .text : { *(.text*) } :hdr\nOVERLAY 0x500000 : AT(0x600000) { .ov1 { *(.fast) } .ov2 { *(.mydata) } } }",
    )
    .unwrap();
    for _ in 0..4 {
        let (_, output) = t.link(&["-flavor", "ld.lld", "-T", script.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("section .ov1 file range overlaps with .ov2"), "{stderr}");
    }
}
