//! End labels in SHF_MERGE sections denote the end of their last fragment.
#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_elf::elf_script::system_ld;
use std::process::Command;

#[test]
fn merged_end_labels_and_section_addends_keep_their_addresses() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let Some(reference_ld) = system_ld() else {
        eprintln!("skipping: GNU ld required for merge endpoint oracle");
        return;
    };
    for fragments in [0, 100] {
        for binding in ["global", "local", "section"] {
            let mut t = TestDir::new();
            let end = if binding == "section" {
                format!(".rodata.str1.1+{}", fragments * 7 + 6)
            } else {
                "endstr".to_owned()
            };
            let label = if binding == "section" {
                String::new()
            } else {
                format!(".{binding} endstr\nendstr:\n")
            };
            // The indirect-only consumer makes the end reference itself
            // responsible for retaining the last fragment under GC.
            for direct_tail_reference in [true, false] {
                let check = if direct_tail_reference {
                    "lea tailstr+6(%rip),%rax\nsub ptr(%rip),%rax\nmov %eax,%edi\n"
                } else {
                    "mov ptr(%rip),%rax\nmov -4(%rax),%edi\nsub $0x006f6c6c,%edi\n"
                };
                let object = t.compile(
                    "end.s",
                    &format!(
                        ".section .rodata.str1.1,\"aMS\",@progbits,1\n\
                     .rept {fragments}\n.asciz \"prefix\"\n.endr\n\
                     .globl tailstr\ntailstr: .asciz \"hello\"\n{label}\
                     .section .data.ptr,\"aw\",@progbits\nptr: .quad {end}\n\
                     .text\n.globl _start\n_start:\n\
                     {check}mov $60,%eax\nsyscall\n"
                    ),
                    &[],
                );
                for gc in [false, true] {
                    for (reference, threads) in [(true, 1), (false, 1), (false, 4)] {
                        let image = t.path("out");
                        let mut command = if reference {
                            Command::new(reference_ld)
                        } else {
                            let mut command = Command::new(bald_executable());
                            command.args(["--no-fork", &format!("--threads={threads}")]);
                            command
                        };
                        if gc {
                            command.arg("--gc-sections");
                        }
                        output_ok(
                            command
                                .env("BALD_CACHE", "off")
                                .arg("--emit-relocs")
                                .arg(&object)
                                .arg("-o")
                                .arg(&image),
                            "link merge end label",
                        );
                        assert_eq!(
                            run(&image).status.code(),
                            Some(0),
                            "{binding}, {fragments} fragments, gc={gc}, \
                             reference={reference}, direct_tail_reference={direct_tail_reference}"
                        );
                        if binding != "section" {
                            assert_eq!(sym_addr(&image, "endstr"), sym_addr(&image, "tailstr") + 6);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn relative_end_pointers_in_shared_libraries_are_relocated() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let Some(reference_ld) = system_ld() else {
        eprintln!("skipping: GNU ld required for merge endpoint oracle");
        return;
    };
    let mut t = TestDir::new();
    let source = t.path("load.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\nint main(int argc, char **argv) {\n\
         (void)argc; void *h=dlopen(argv[1], RTLD_NOW); if (!h) return 1;\n\
         int (*check)(void) = (int (*)(void))dlsym(h, \"check\");\n\
         if (!check) return 2; return check(); }\n",
    )
    .unwrap();
    let consumer = t.path("load");
    output_ok(
        Command::new("cc")
            .arg(&source)
            .args(["-ldl", "-o"])
            .arg(&consumer),
        "compile merged pointer consumer",
    );
    for target in ["endstr", ".rodata.str1.1+6"] {
        let object = t.obj(
            "library.s",
            &format!(
                ".section .rodata.str1.1,\"aMS\",@progbits,1\n\
                 str: .asciz \"hello\"\nendstr:\n\
                 .data\nptr: .quad {target}\n\
                 .text\n.globl check\ncheck:\n\
                 lea str+6(%rip),%rax\ncmp ptr(%rip),%rax\n\
                 setne %al\nmovzbl %al,%eax\nret\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        for (reference, threads) in [(true, 1), (false, 1), (false, 4)] {
            let library = t.path("library.so");
            let mut command = if reference {
                Command::new(reference_ld)
            } else {
                let mut command = Command::new(bald_executable());
                command.args(["--no-fork", &format!("--threads={threads}")]);
                command
            };
            output_ok(
                command
                    .env("BALD_CACHE", "off")
                    .arg("-shared")
                    .arg(&object)
                    .arg("-o")
                    .arg(&library),
                "link relative merged pointer",
            );
            output_ok(
                Command::new(&consumer).arg(&library),
                "load relative merged pointer",
            );
        }
    }
}
