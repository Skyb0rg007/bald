#![cfg(target_os = "linux")]
//! A 16-bit `movw foo@GOTPCREL(%rip), %ax` has no 32-bit immediate form.
//! GNU-mode non-PIC relaxation wrote `mov $imm32` behind the operand-size
//! prefix, which takes a 2-byte immediate, so the following instructions
//! decoded as garbage. The load must stay a GOT load (or become a `lea`).
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, run};

#[test]
fn a_sixteen_bit_got_load_is_not_turned_into_an_immediate() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "w.s",
        ".text\n.globl _start\n_start:\n  xorl %eax, %eax\n  movw foo@GOTPCREL(%rip), %ax\n  leaq foo(%rip), %rcx\n\
         \x20 xorl %edi, %edi\n  cmpw %ax, %cx\n  sete %dil\n  movl $60, %eax\n  syscall\n  ud2\n\
         .data\n.globl foo\nfoo: .quad 1\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for mode in ["-static", "-no-pie"] {
        let exe = t.link_ok(&["--personality=gnu", mode]);
        assert_eq!(run(&exe).status.code(), Some(1), "{mode}");
    }
}
