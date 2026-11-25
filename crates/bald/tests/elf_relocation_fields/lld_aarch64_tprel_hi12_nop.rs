#![cfg(target_os = "linux")]
//! LLD writes a local-exec `add xN, xN, #:tprel_hi12:v` whose high part is
//! zero as a `nop` (unless --no-relax, or when the registers differ).
//! bald's LLD personality kept the `add`.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn a_zero_high_tprel_add_becomes_a_nop() {
    if !available("clang") || !available("llvm-objdump") {
        eprintln!("skipping: clang and llvm-objdump required");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("t.s"),
        ".text\n.globl _start\n_start:\n  mrs x0, tpidr_el0\n  add x0, x0, #:tprel_hi12:v\n  add x0, x0, #:tprel_lo12_nc:v\n\
         \x20 add x1, x0, #:tprel_hi12:v\n  ret\n.section .tbss,\"awT\",%nobits\n.p2align 2\nv: .space 4\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args(["--target=aarch64-linux-gnu", "-c", "t.s", "-o", "t.o"]),
        "clang",
    );
    for (extra, nops) in [(None, 1), (Some("--no-relax"), 0)] {
        let out = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["--personality=lld", "-static"])
                .args(extra)
                .arg(t.path("t.o"))
                .arg("-o")
                .arg(&out),
            "bald",
        );
        let dump = output_ok(Command::new("llvm-objdump").arg("-d").arg(&out), "objdump");
        let text = String::from_utf8_lossy(&dump.stdout);
        assert_eq!(text.matches("\tnop").count(), nops, "{extra:?}:\n{text}");
        assert!(text.contains("add\tx1, x0"), "{text}");
    }
}
