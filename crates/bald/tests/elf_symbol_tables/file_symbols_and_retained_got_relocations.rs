#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::Command;

#[test]
fn missing_file_symbols_are_synthesized_without_shifting_relocation_targets() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for file in [false, true] {
        let object = t.obj("assembly.s", &format!("{}\n.text\n.globl _start\n_start: ret\n.data\n.type local,@object\nlocal: .quad 7\n.globl pointer\npointer: .reloc .,R_X86_64_64,local\n.quad 0\n", if file { ".file \"provided.c\"" } else { "" }), &[]);
        for unique in [false, true] {
            let image = t.path("image");
            let mut command = Command::new(bald_bfd_executable());
            command.env("BALD_CACHE", "0").args(["--no-fork", "--emit-relocs"]);
            if unique {
                command.args(["-z", "unique-symbol"]);
            }
            let result = command.arg(&object).arg("-o").arg(&image).output().unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let table = readelf_stdout(&["-sW"], &image);
            let files: Vec<_> = table.lines().filter(|line| line.contains(" FILE ")).collect();
            assert_eq!(files.len(), 1, "{table}");
            assert!(files[0].ends_with(if file { "provided.c" } else { "assembly.o" }), "{table}");
            let local = if unique { "local.0" } else { "local" };
            let records = readelf_stdout(&["-rW"], &image);
            assert!(records.contains(local), "{records}");
            let pointer = u64::from_le_bytes(read_at_va(&image, sym_addr(&image, "pointer"), 8).try_into().unwrap());
            assert_eq!(pointer, sym_addr(&image, local));
        }
    }
}

#[test]
fn retained_got_relocations_describe_the_relaxed_instruction_and_addend() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for absolute in [false, true] {
        let definition = if absolute {
            ".globl target\n.set target,0x1234\n"
        } else {
            ".data\n.globl target\n.hidden target\ntarget: .quad 7\n"
        };
        let object = t.obj(
            "got.s",
            &format!(".text\n.globl _start\n_start: mov target@GOTPCREL(%rip),%rax\n ret\n{definition}"),
            &[],
        );
        for lld in [false, true] {
            for reference in [false, true] {
                for relax in [false, true] {
                    let image = t.path("got");
                    let mut command = if reference {
                        if lld { reference_lld(Flavor::LdLld) } else { Command::new("ld.bfd") }
                    } else {
                        let mut command = Command::new(bald_bfd_executable());
                        command.args(["-flavor", if lld { "ld.lld" } else { "ld.bfd" }]);
                        command.arg("--no-fork");
                        command
                    };
                    command.env("BALD_CACHE", "0").arg("--emit-relocs");
                    if !relax {
                        command.arg("--no-relax");
                    }
                    let result = command.arg(&object).arg("-o").arg(&image).output().unwrap();
                    assert!(result.status.success(), "{command:?}: {}", String::from_utf8_lossy(&result.stderr));
                    let rows = readelf_stdout(&["-rW"], &image);
                    let code = read_at_va(&image, sym_addr(&image, "_start"), 7);
                    // GNU rewrites the emitted relocation when relaxing to an
                    // immediate; LLD retains the input relocation and addend.
                    let expected = if relax && !lld { "R_X86_64_32S" } else { "R_X86_64_REX_GOTPCRELX" };
                    let addend = if relax && !lld { "target + 0" } else { "target - 4" };
                    assert!(
                        rows.lines().any(|line| line.contains(expected) && line.ends_with(addend)),
                        "{command:?}: {rows}"
                    );
                    if absolute && lld && relax {
                        // LLD keeps this load indirect; Bald may fold it to
                        // the same immediate. Both encodings must load 0x1234.
                        assert!([0x8b, 0xc7].contains(&code[1]), "{command:?}: {code:x?}");
                    } else {
                        assert_eq!(
                            code[1],
                            if !relax {
                                0x8b
                            } else if !lld {
                                0xc7
                            } else {
                                0x8d
                            },
                            "{command:?}"
                        );
                    }
                    let field = i32::from_le_bytes(code[3..7].try_into().unwrap()) as i64;
                    let relative = sym_addr(&image, "_start").wrapping_add(7).wrapping_add_signed(field);
                    let loaded = match code[1] {
                        0x8b => u64::from_le_bytes(read_at_va(&image, relative, 8).try_into().unwrap()),
                        0x8d => relative,
                        0xc7 => field as u64,
                        _ => unreachable!(),
                    };
                    assert_eq!(loaded, sym_addr(&image, "target"), "{command:?}: {code:x?}");
                }
            }
        }
    }
}
