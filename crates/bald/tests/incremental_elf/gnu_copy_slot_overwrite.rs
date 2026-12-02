#![cfg(target_os = "linux")]
//! GNU mode puts copy-relocation slots at the start of `.bss`. Relinking
//! over an existing output cleared each linker-made content's file range,
//! NOBITS ones too, so a slot past the end of the file failed the second
//! link with an internal error, and the previous output was gone.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn relinking_over_an_output_with_a_copy_slot_past_its_end_works() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj("a.c", "int a8k __attribute__((aligned(8192))) = 10;\n", &["-fPIC"]);
    let library = t.path("liba.so");
    output_ok(
        Command::new(bald_executable()).args(["-flavor", "ld.bfd", "-shared", "-o"]).arg(&library).arg(&lib),
        "bald -shared",
    );
    let start = t.obj("s.s", ".text\n.globl _start\n_start:\n  mov a8k(%rip), %eax\n  ret\n", &[]);
    let bss = t.obj("b.s", ".bss\nsmall: .zero 4\n", &[]);
    let exe = t.path("out");
    for pass in ["fresh", "relink"] {
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["-flavor", "ld.bfd"])
                .args([&start, &bss, &library])
                .arg("-o")
                .arg(&exe),
            pass,
        );
        assert!(exe.exists(), "{pass}");
    }
}
