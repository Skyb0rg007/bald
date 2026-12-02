#![cfg(target_os = "linux")]
//! GNU ld anchors `__global_pointer$` at `__SDATA_BEGIN__` + 0x800, the end
//! of file-backed data, and relaxes small-data accesses against it. With
//! no `.sdata` or `.data` contents bald found no section owning gp (the
//! empty `.data` every `as` object carries stood in) and relaxed nothing.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn small_data_relaxes_against_gp_without_a_data_section() {
    if !available("riscv64-linux-gnu-as") || !available("riscv64-linux-gnu-objdump") {
        eprintln!("skipping: riscv64 binutils missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("a.s"),
        " .text\n .globl _start\n_start:\n .option push\n .option norelax\n lla gp, __global_pointer$\n .option pop\n\
         \x20li a1, 42\n lui a0, %hi(v)\n sw a1, %lo(v)(a0)\n lui a0, %hi(v)\n lw a0, %lo(v)(a0)\n li a7, 93\n ecall\n\
         \x20.section .sbss,\"aw\",@nobits\n .p2align 2\n .space 256\nv: .space 4\n",
    )
    .unwrap();
    output_ok(
        Command::new("riscv64-linux-gnu-as").current_dir(t.dir.path()).args(["-march=rv64gc", "a.s", "-o", "a.o"]),
        "as",
    );
    let exe = t.path("out");
    output_ok(
        Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["-flavor", "ld.bfd", "a.o", "-o"])
            .arg(&exe),
        "bald",
    );
    let dump = output_ok(Command::new("riscv64-linux-gnu-objdump").arg("-d").arg(&exe), "objdump");
    let text = String::from_utf8_lossy(&dump.stdout);
    assert_eq!(text.matches("(gp)").count(), 2, "{text}");
    assert!(!text.contains("lui\ta0"), "{text}");
}
