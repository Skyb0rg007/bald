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
            ".text\n.globl _start\n_start:\n.cfi_startproc\n.cfi_personality 0, personality\n.cfi_lsda 0, lsda\n{instruction}\n.cfi_endproc\npersonality:\n{instruction}\n.section .gcc_except_table,\"a\"\nlsda: .byte 0\n"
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
            assert!(
                records.matches(relocation).count() >= 2,
                "{target}: {records}"
            );
            assert!(
                readelf_stdout(&["-dW"], &image).contains("TEXTREL"),
                "{target}"
            );
        }
    }
}

#[test]
fn i386_imported_personality_keeps_its_rel_addend_in_the_frame_word() {
    use bald_test_support_base::elf_tools::read_at_va;
    let t = TestDir::new();
    let provider = clang_object(
        &t.path("provider.s"),
        ".text\n.globl personality\n.type personality,@function\npersonality: ret\n",
        &["--target=i386-linux-gnu"],
    );
    let dso = t.path("libpersonality.so");
    output_ok(
        Command::new("ld")
            .args(["-m", "elf_i386", "-shared", "-o"])
            .arg(&dso)
            .arg(provider),
        "personality DSO",
    );
    let caller = clang_object(
        &t.path("caller.s"),
        ".text\n.globl _start\n_start:\n.cfi_startproc\n.set pers_addend, personality+4\n.cfi_personality 0, pers_addend\nret\n.cfi_endproc\n",
        &["--target=i386-linux-gnu"],
    );
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-pie", "-o"])
            .arg(&image)
            .arg(caller)
            .arg(dso),
        "i386 PIE",
    );
    let relocations = readelf_stdout(&["-rW"], &image);
    let record = relocations
        .lines()
        .find(|line| line.contains("R_386_32") && line.contains("personality"))
        .unwrap();
    let address = u64::from_str_radix(record.split_whitespace().next().unwrap(), 16).unwrap();
    assert_eq!(
        u32::from_le_bytes(read_at_va(&image, address, 4).try_into().unwrap()),
        4
    );
    assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
}
