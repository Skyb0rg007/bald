#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::Command;

#[test]
fn dynamic_relocations_use_the_output_sections_write_permission() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "merged.s",
        ".text\n.globl get\n.type get,@function\n\
         get: mov ptr(%rip),%rax\n mov (%rax),%eax\n ret\n\
         .section .rodata,\"a\",@progbits\nptr: .quad value\n\
         .data\nvalue: .long 42\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("merged.ld");
    std::fs::write(
        &script,
        "SECTIONS { .merged : { *(.rodata) *(.data) } } INSERT AFTER .text;",
    )
    .unwrap();
    let loader = t.path("loader");
    let source = t.path("loader.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\nint main(int c, char **v) {\n\
         void *h = dlopen(v[1], RTLD_NOW); if (!h) return 1;\n\
         int (*get)(void) = dlsym(h, \"get\"); return !get || get() != 42; }\n",
    )
    .unwrap();
    output_ok(
        Command::new("cc")
            .arg(&source)
            .args(["-ldl", "-o"])
            .arg(&loader),
        "compile loader",
    );
    for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
        for threads in ["--threads=1", "--threads=4"] {
            for text in ["text", "notext"] {
                let library = t.path("merged.so");
                let mut command = Command::new(&linker);
                command.env("BALD_CACHE", "off").arg("-shared");
                if linker == bald_executable() {
                    command.args(["--no-fork", threads]);
                }
                output_ok(
                    command
                        .args(["-z", text, "-T"])
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&library),
                    "link writable output containing read-only input relocations",
                );
                let dynamic = readelf_stdout(&["-dW"], &library);
                assert!(!dynamic.contains("TEXTREL"), "{dynamic}");
                output_ok(
                    Command::new(&loader).arg(&library),
                    "run relocated merged output",
                );
            }
        }
    }
    // Without the writable merge, this really is a text relocation.
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-shared", "-z", "text"])
        .arg(&object)
        .arg("-o")
        .arg(t.path("readonly.so"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("read-only section"));
}
