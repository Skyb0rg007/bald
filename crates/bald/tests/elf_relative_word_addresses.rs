//! Packing and loader store forms follow placed addresses, including script replay.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, read_at_va, sym_addr};
use bald_test_support_elf::elf_debug::relr_places;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

#[test]
fn relr_split_settles_after_odd_output_bases_and_input_alignment() {
    if !available("llvm-mc") {
        return;
    }
    for (alignment, prefix, base, subalign) in [
        (1, 0, 0x10001, None),
        (1, 1, 0x10001, None),
        (1, 2, 0x10001, None),
        (2, 0, 0x10001, None),
        (8, 0, 0x10001, None),
        (1, 0, 0x10002, None),
        (1, 2, 0x10002, None),
        (8, 0, 0x10002, Some(1)),
        (8, 0, 0x10001, Some(1)),
        (1, 0, 0x10002, Some(2)),
        (8, 0, 0x10002, Some(4)),
    ] {
        let t = TestDir::new();
        let source = t.path("word.s");
        std::fs::write(&source, format!(
            ".text\n.globl _start\n_start: ret\n.section .data.words,\"aw\",@progbits\n.balign {alignment}\n.zero {prefix}\n.globl pointer\npointer: .quad target\n.data\n.balign 8\ntarget: .quad 42\n.section .note.GNU-stack,\"\",@progbits\n"
        )).unwrap();
        let object = t.path("word.o");
        output_ok(
            Command::new("llvm-mc")
                .args(["-filetype=obj", "-triple=x86_64-linux-gnu"])
                .arg(&source)
                .arg("-o")
                .arg(&object),
            "assemble address-sensitive word",
        );
        let script = t.path("word.ld");
        let subalign = subalign.map_or_else(String::new, |align| format!("SUBALIGN({align})"));
        std::fs::write(
            &script,
            format!("SECTIONS {{ .words {base:#x} : {subalign} {{ *(.data.words) }} }} INSERT AFTER .data;\n"),
        )
        .unwrap();
        for reference in [std::path::PathBuf::from("/usr/bin/ld"), reference_lld_path(Flavor::LdLld)] {
            let expected = t.path("reference.so");
            output_ok(
                Command::new(&reference)
                    .args(["-shared", "-z", "pack-relative-relocs", "-T"])
                    .arg(&script)
                    .arg(&object)
                    .arg("-o")
                    .arg(&expected),
                "link reference address-sensitive word",
            );
            let reference_pointer = sym_addr(&expected, "pointer");
            let reference_packed = relr_places(&expected).contains(&reference_pointer);
            eprintln!(
                "reference {reference:?} align={alignment} prefix={prefix}: pointer={reference_pointer:#x}, packed={reference_packed}"
            );
            let flavor = if reference.file_name().unwrap() == "ld" { "ld" } else { "ld.lld" };
            let linker = t.path(flavor);
            if !linker.exists() {
                std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
            }
            for deferred in [false, true] {
                let image = t.path("bald.so");
                let mut command = Command::new(&linker);
                command
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", "-shared", "-z", "pack-relative-relocs", "-T"])
                    .arg(&script);
                if deferred {
                    command.arg("--no-apply-dynamic-relocs");
                }
                output_ok(command.arg(&object).arg("-o").arg(&image), "link address-sensitive word");
                let pointer = sym_addr(&image, "pointer");
                assert_eq!(pointer, reference_pointer, "{alignment}/{prefix}/{flavor}");
                assert_eq!(relr_places(&image).contains(&pointer), reference_packed, "{alignment}/{prefix}/{flavor}");
                let word = u64::from_le_bytes(read_at_va(&image, pointer, 8).try_into().unwrap());
                assert_eq!(word, if deferred && !reference_packed { 0 } else { sym_addr(&image, "target") });
            }
        }
    }
}
