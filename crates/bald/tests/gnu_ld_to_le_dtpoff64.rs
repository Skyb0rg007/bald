#![cfg(target_os = "linux")]
//! After GNU's LD -> LE relaxation `%rax` holds the thread pointer, so a
//! `movabsq $x@dtpoff, %rdx` in the sequence must be TP-relative, as
//! DTPOFF32 already was. bald left DTPOFF64 DTP-relative and the program
//! read a wrong address.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_libc::bald_as_ld;
use std::process::Command;

#[test]
fn dtpoff64_in_relaxed_code_is_thread_pointer_relative() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let dir = bald_as_ld(&t);
    std::fs::write(
        t.path("a.s"),
        ".text\n.globl getb\ngetb:\n  pushq %rbx\n  leaq tb@tlsld(%rip), %rdi\n  call __tls_get_addr@PLT\n\
         \x20 movabsq $tb@dtpoff, %rdx\n  addq %rdx, %rax\n  popq %rbx\n  ret\n\
         .section .tdata,\"awT\",@progbits\n.align 8\nta: .quad 1\ntb: .quad 2\n.section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    std::fs::write(t.path("m.c"), "long *getb(void);\nint main(void) { return (int)*getb(); }\n").unwrap();
    let exe = t.path("out");
    output_ok(
        Command::new("cc")
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", dir.display()))
            .args(["-Wl,--personality=gnu", "-o"])
            .arg(&exe)
            .args([t.path("m.c"), t.path("a.s")]),
        "cc",
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(2));
}
