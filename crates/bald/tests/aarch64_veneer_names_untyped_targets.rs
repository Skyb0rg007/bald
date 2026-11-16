#![cfg(target_os = "linux")]
//! GNU ld names a veneer `__<target>_veneer` and LLD
//! `__AArch64AbsLongThunk_<target>` after the branch's target whatever its
//! type. bald named only function targets, and an untyped or object target
//! by its address (`__0x20400000_veneer`).
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::process::Command;

#[test]
fn veneers_to_untyped_targets_carry_their_names() {
    if !available("aarch64-linux-gnu-as") {
        eprintln!("skipping: aarch64 assembler missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("v.s"),
        ".text\n.globl _start\n.type _start,%function\n_start:\n  bl notype\n  bl obj\n  ret\n\
         .section .text.far,\"ax\"\n.globl notype, obj\nnotype: ret\n.type obj,%object\nobj: ret\n",
    )
    .unwrap();
    std::fs::write(
        t.path("far.ld"),
        "ENTRY(_start)\nSECTIONS { . = 0x400000; .text : { *(.text) } .far 0x20400000 : { *(.text.far) } }\n",
    )
    .unwrap();
    output_ok(Command::new("aarch64-linux-gnu-as").current_dir(t.dir.path()).args(["v.s", "-o", "v.o"]), "as");
    for (personality, names) in [
        ("--personality=gnu", ["__notype_veneer", "__obj_veneer"]),
        ("--personality=lld", ["__AArch64AbsLongThunk_notype", "__AArch64AbsLongThunk_obj"]),
    ] {
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args([personality, "-static", "-T", "far.ld", "v.o", "-o"])
                .arg(&exe),
            "bald",
        );
        let symbols = readelf_stdout(&["-sW"], &exe);
        for name in names {
            assert!(symbols.lines().any(|line| line.ends_with(&format!(" {name}"))), "{name}:\n{symbols}");
        }
    }
}
