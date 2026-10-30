#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use std::process::Command;

#[test]
fn gnu_pic_absolute_personality_words_have_loader_relocations() {
    let t = TestDir::new();
    for (target, instruction, relocation) in [
        ("i386-linux-gnu", "ret", "R_386_RELATIVE"),
        ("x86_64-linux-gnu", "ret", "R_X86_64_RELATIVE"),
        ("aarch64-linux-gnu", "ret", "R_AARCH64_RELATIVE"),
        ("riscv64-linux-gnu", "ret", "R_RISCV_RELATIVE"),
        ("loongarch64-linux-gnu", "ret", "R_LARCH_RELATIVE"),
        ("powerpc64le-linux-gnu", "blr", "R_PPC64_RELATIVE"),
        ("s390x-linux-gnu", "br %r14", "R_390_RELATIVE"),
        ("armv7a-linux-gnueabihf", "bx lr", "R_ARM_RELATIVE"),
    ] {
        // Keep the personality local to cover the local-symbol scan fast path.
        let source = format!(
            ".text\n.globl _start\n_start:\n.cfi_startproc\n.cfi_personality 0, personality\n{instruction}\n.cfi_endproc\npersonality:\n{instruction}\n"
        );
        let object = clang_object(&t.path("cfi.s"), &source, &[&format!("--target={target}")]);
        for mode in ["-pie", "-shared"] {
            let image = t.path("out");
            output_ok(
                Command::new(bald_executable())
                    .args(["--no-fork", mode, "-o"])
                    .arg(&image)
                    .arg(&object),
                target,
            );
            let records = readelf_stdout(&["-rW"], &image);
            assert!(records.contains(relocation), "{target}: {records}");
            assert!(
                readelf_stdout(&["-dW"], &image).contains("TEXTREL"),
                "{target}"
            );
        }
    }
}
