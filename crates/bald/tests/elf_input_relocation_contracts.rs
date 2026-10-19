#![cfg(target_os = "linux")]

use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

fn put(bytes: &mut [u8], at: usize, value: u64, width: usize) {
    bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

#[test]
fn unsupported_or_inconsistent_tables_fail_instead_of_losing_relocations() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let original = t.obj(
        "tables.s",
        ".text\n.globl _start\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n\
         .section .data.a,\"aw\",@progbits\n .quad _start\n .quad 0\n\
         .section .data.b,\"aw\",@progbits\n .quad _start\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let original = std::fs::read(original).unwrap();
    let view = Elf64View::parse(&original).unwrap();
    let index = |name: &[u8]| {
        view.sections()
            .position(|s| view.section_name(s) == Some(name))
            .unwrap()
    };
    let ra = index(b".rela.data.a");
    let rb = index(b".rela.data.b");
    let data = index(b".data.a");
    let shdr = |index| view.section_table_offset() + index * 64;
    let rela_offset = view
        .section(ra)
        .unwrap()
        .file_range(original.len())
        .unwrap()
        .start;
    let rb_offset = view
        .section(rb)
        .unwrap()
        .file_range(original.len())
        .unwrap()
        .start;
    for (case, expected) in [
        ("rel", "ELF64 REL relocations are not supported"),
        ("duplicate", "multiple relocation sections"),
        ("foreign-link", "does not link to the object's symbol table"),
        ("stride", "invalid RELA entry size"),
    ] {
        let mut bytes = original.clone();
        match case {
            "rel" => {
                put(&mut bytes, shdr(ra) + 4, 9, 4); // SHT_REL, one 16-byte record.
                put(&mut bytes, shdr(ra) + 32, 16, 8);
                put(&mut bytes, shdr(ra) + 56, 16, 8);
                // This is a genuine REL record with an in-place addend.
                put(&mut bytes, rela_offset, 0, 8);
            }
            "duplicate" => {
                put(&mut bytes, shdr(rb) + 44, data as u64, 4);
                put(&mut bytes, rb_offset, 8, 8);
            }
            "foreign-link" => put(&mut bytes, shdr(ra) + 40, data as u64, 4),
            "stride" => put(&mut bytes, shdr(ra) + 56, 16, 8),
            _ => unreachable!(),
        }
        let input = t.path(&format!("{case}.o"));
        std::fs::write(&input, bytes).unwrap();
        for partial in [false, true] {
            for archive in [false, true] {
                let path = if archive {
                    let path = t.path("tables.a");
                    let _ = std::fs::remove_file(&path);
                    assert!(
                        Command::new("ar")
                            .arg("rcs")
                            .arg(&path)
                            .arg(&input)
                            .status()
                            .unwrap()
                            .success()
                    );
                    path
                } else {
                    input.clone()
                };
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "off").arg("--no-fork");
                if partial {
                    command.arg("-r");
                }
                if archive {
                    command.arg("--whole-archive");
                }
                let output = command
                    .arg(&path)
                    .arg("-o")
                    .arg(t.path("image"))
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !output.status.success(),
                    "accepted {case}/{partial}/{archive}"
                );
                assert!(
                    stderr.contains(expected),
                    "{case}/{partial}/{archive}: {stderr}"
                );
                assert!(!stderr.contains("panicked"), "{stderr}");
            }
        }
    }
}
