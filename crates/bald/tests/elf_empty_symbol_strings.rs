#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn empty_symbol_strings_keep_local_relocation_targets() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "empty.s",
        ".text\nmov .Lpointer(%rip),%rax\nxor %edi,%edi\n\
         cmpq $7,(%rax)\nsetne %dil\nmov $60,%eax\nsyscall\n\
         .data\n.Lpointer: .quad .Lvalue\n.Lvalue: .quad 7\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let mut bytes = std::fs::read(&object).unwrap();
    let view = Elf64View::parse(&bytes).unwrap();
    let symtab = view.sections().find(|s| s.section_type() == 2).unwrap();
    let strings = view.section_table_offset() + symtab.link() as usize * 64;
    // All names are zero: only null and local section symbols remain. The
    // section's payload is now empty, rather than the usual single NUL byte.
    bytes[strings + 32..strings + 40].fill(0);
    std::fs::write(&object, bytes).unwrap();
    let archive = t.path("empty.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&object),
        "archive unnamed section symbols",
    );
    for threads in ["--threads=1", "--threads=4"] {
        for archive_input in [false, true] {
            for partial in [false, true] {
                let mut input = if archive_input { &archive } else { &object };
                let intermediate = t.path("partial.o");
                if partial {
                    let mut command = Command::new(bald_executable());
                    command
                        .env("BALD_CACHE", "off")
                        .args(["--no-fork", threads, "-r"]);
                    if archive_input {
                        command.arg("--whole-archive");
                    }
                    output_ok(
                        command.arg(input).arg("-o").arg(&intermediate),
                        "partial link empty symbol strings",
                    );
                    input = &intermediate;
                }
                let executable = t.path("image");
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "off").args([
                    "--no-fork",
                    threads,
                    "--defsym=_start=ADDR(.text)",
                ]);
                if archive_input && !partial {
                    command.arg("--whole-archive");
                }
                output_ok(
                    command.arg(input).arg("-o").arg(&executable),
                    "final link empty symbol strings",
                );
                output_ok(
                    &mut Command::new(&executable),
                    "execute local section-relative relocations",
                );
            }
        }
    }
}
