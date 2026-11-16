#![cfg(target_os = "linux")]
//! GNU ld extracts no archive member for a name a script or `--defsym`
//! assigns, except for an assignment that reads the name it assigns
//! (`fc = fc + 0`, `--defsym=fc=fc`): that read is of the definition it
//! replaces. bald dropped that read, so nothing defined `fc`; the alias form
//! failed ("undefined or cyclic") and the expression forms silently bound
//! `fc`, and every alias of it, to address zero.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, run};

#[test]
fn an_assignment_reading_its_own_name_extracts_the_member_that_defines_it() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start:\n  call g\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let member = t.obj(
        "fc.s",
        ".text\n.globl fc\n.type fc,@function\nfc:\n  mov $7, %eax\n  ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.archive("libfc.a", &[&member], "rcs");
    let script = t.path("self.ld");
    std::fs::write(&script, "fc = fc + 0;\ng = fc;\n").unwrap();
    let script = script.to_str().unwrap();
    for args in [
        &["--defsym=fc=fc", "--defsym=g=fc"][..],
        &["--defsym=g=fc", "--defsym=fc=fc"],
        &["--defsym=fc=fc+0", "--defsym=g=fc"],
        &[script],
    ] {
        let mut link = vec!["--personality=gnu", "-static"];
        link.extend_from_slice(args);
        let exe = t.link_ok(&link);
        assert_eq!(run(&exe).status.code(), Some(7), "{args:?}");
    }
}
