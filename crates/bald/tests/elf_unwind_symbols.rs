//! Unwind labels retain byte offsets and section-relative loader semantics.
#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::Command;

#[test]
fn labels_inside_surviving_unwind_records_keep_their_byte_offsets() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    // CIE version/augmentation at byte 8; the FDE's address range at byte 36.
    for (offset, expected) in [(8, 0x00527a01), (36, 18)] {
        for binding in ["global", "local"] {
            let mut t = TestDir::new();
            let object = t.compile(
                "unwind.s",
                &format!(
                    ".text\n.globl _start\n_start:\n.cfi_startproc\n\
                 mov record(%rip),%eax\nsub ${expected},%eax\n\
                 mov %eax,%edi\nmov $60,%eax\nsyscall\n.cfi_endproc\n\
                 .section .eh_frame,\"a\",@progbits\n\
                 .{binding} record\n.set record, .eh_frame+{offset}\n"
                ),
                &[],
            );
            for (reference, threads) in [(true, 1), (false, 1), (false, 4)] {
                let image = t.path("out");
                let mut command = if reference {
                    reference_lld(Flavor::LdLld)
                } else {
                    let mut command = Command::new(bald_executable());
                    command.args(["--no-fork", &format!("--threads={threads}")]);
                    command
                };
                output_ok(
                    command
                        .env("BALD_CACHE", "off")
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "link interior unwind label",
                );
                assert_eq!(run(&image).status.code(), Some(0), "{binding}/{reference}");
            }
        }
    }
}

#[test]
fn shared_unwind_exports_are_rebased_by_the_loader() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "library.s",
        ".text\n.globl f\nf:\n.cfi_startproc\nret\n.cfi_endproc\n\
         .section .eh_frame,\"a\",@progbits\n\
         .globl eh_start,eh_version\n\
         .set eh_start, .eh_frame\n.set eh_version, .eh_frame+8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let consumer = t.path("consumer");
    let source = t.path("consumer.c");
    std::fs::write(
        &source,
        r#"#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
int main(int argc, char **argv) {
    (void)argc;
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) return 1;
    const unsigned char *start = dlsym(h, "eh_start");
    const unsigned char *version = dlsym(h, "eh_version");
    Dl_info info;
    if (!start || !version || !dladdr(start, &info)) return 2;
    if (version != start + 8) return 3;
    if (memcmp(version, "\1zR", 3)) return 4;
    return dlclose(h) != 0;
}
"#,
    )
    .unwrap();
    output_ok(
        Command::new("cc")
            .arg(&source)
            .args(["-ldl", "-o"])
            .arg(&consumer),
        "compile dlopen consumer",
    );
    for (reference, threads) in [(true, 1), (false, 1), (false, 4)] {
        let library = t.path("library.so");
        let mut command = if reference {
            reference_lld(Flavor::LdLld)
        } else {
            let mut command = Command::new(bald_executable());
            command.args(["--no-fork", &format!("--threads={threads}")]);
            command
        };
        output_ok(
            command
                .env("BALD_CACHE", "off")
                .args(["-shared", "--hash-style=both"])
                .arg(&object)
                .arg("-o")
                .arg(&library),
            "link unwind exports",
        );
        output_ok(Command::new(&consumer).arg(&library), "load unwind exports");
        let dynamic = readelf_stdout(&["--dyn-syms", "-W"], &library);
        for name in ["eh_start", "eh_version"] {
            let row = dynamic.lines().find(|row| row.ends_with(name)).unwrap();
            assert!(!row.contains(" ABS ") && !row.contains(" UND "), "{row}");
        }
        assert_eq!(
            sym_addr(&library, "eh_version"),
            sym_addr(&library, "eh_start") + 8
        );
    }
}
