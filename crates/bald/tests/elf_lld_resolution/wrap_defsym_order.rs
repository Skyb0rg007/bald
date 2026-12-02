#![cfg(target_os = "linux")]
//! Under `--wrap=fd`, LLD's `--defsym=fd=fe` defines the wrapper: the
//! assignment's name is renamed with the references, so a call to `fd` runs
//! `fe`. An absolute `--defsym` anywhere on the command line makes bald
//! rebuild the defsyms in option order, and the rebuilt assignment kept its
//! old name: the call ran the object's `__wrap_fd` instead.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, run};

#[test]
fn a_defsym_to_a_wrapped_name_defines_the_wrapper_beside_an_absolute_defsym() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start:\n  call fd\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n\
         .globl fe\nfe:\n  mov $7, %eax\n  ret\n\
         .globl __wrap_fd\n__wrap_fd:\n  mov $9, %eax\n  ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for extra in [&[][..], &["--defsym=zz=0x10"], &["--defsym=zz=0x10", "--defsym=yy=0x20"]] {
        let mut args = vec!["-flavor", "ld.lld", "-static", "--wrap=fd", "--defsym=fd=fe"];
        args.extend_from_slice(extra);
        let exe = t.link_ok(&args);
        assert_eq!(run(&exe).status.code(), Some(7), "{args:?}");
    }
}
