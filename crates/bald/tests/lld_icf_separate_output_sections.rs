#![cfg(target_os = "linux")]
//! Without a linker script, LLD folds identical code only within one
//! output section. LLD-mode bald folded code across them, so a function in
//! its own `.ramfunc` section merged into an identical `.text` one: the
//! section vanished and the two functions' addresses compared equal.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn identical_code_in_different_outputs_stays_apart() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.section .text._start,\"ax\",@progbits\n_start: call f1\ncall f2\ncall f3\nret\n\
         .section .text.f1,\"ax\",@progbits\nf1: mov $1, %eax\nret\n\
         .section .foo,\"ax\",@progbits\nf2: mov $1, %eax\nret\n\
         .section .bar,\"ax\",@progbits\nf3: mov $1, %eax\nret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for prefix in [&[][..], &["-z", "keep-text-section-prefix"][..]] {
        let mut args = vec!["--personality=lld", "--icf=all", "--print-icf-sections"];
        args.extend_from_slice(prefix);
        let (image, output) = t.link(&args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(!report.contains("removing identical section"), "{prefix:?}: {report}");
        let sections = readelf_stdout(&["-SW"], &image);
        assert!(sections.contains(" .foo ") && sections.contains(" .bar "), "{sections}");
    }
}
