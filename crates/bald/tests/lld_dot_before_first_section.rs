#![cfg(target_os = "linux")]
//! In ld.lld mode a dot assignment before the first output section reads
//! `.` relative to that section, whose end the evaluator marks with its
//! start minus one. A sum that only lands on that value (`. = . + 7` with
//! the section at 8) is an address, not the marker: it used to be read as
//! the section's end, and the layout alternated until it gave up ("the
//! script's layout does not settle").
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::sym_addr;
use std::process::Command;

#[test]
fn a_dot_one_below_the_next_section_is_an_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "dot.s",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.p2align 3\n.globl table\ntable: .quad 1, 2, 3\n",
        &[],
    );
    let driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &driver).unwrap();
    for (step, table) in [(6u64, 8u64), (7, 8), (8, 8), (15, 16), (0x47, 0x48)] {
        let script = t.path("dot.ld");
        std::fs::write(&script, format!("SECTIONS {{ . = . + {step:#x}; }}")).unwrap();
        let image = t.path("image");
        output_ok(
            Command::new(&driver).env("BALD_CACHE", "0").arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
            "ld.lld",
        );
        assert_eq!(sym_addr(&image, "table"), table, ". = . + {step:#x}");
    }
}
