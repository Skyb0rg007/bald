#![cfg(target_os = "linux")]
//! A BTI landing pad inserted before an input section that follows a script
//! assignment (`. += 0x8000000;`) folded the gap into the previous input's
//! advance, so the assignment was applied twice: the callee moved, the
//! veneer pointed at empty space and the program died with SIGILL.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn a_bti_pad_after_a_script_gap_keeps_the_gap_once() {
    if !available("aarch64-linux-gnu-as") || !available("qemu-aarch64-static") {
        eprintln!("skipping: aarch64 assembler or qemu missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("pad.s"),
        ".text\n.globl _start\n.type _start,%function\n_start:\n  bti c\n  mov x3, #40\n  bl far\n  mov x0, x3\n\
         \x20 mov x8, #93\n  svc #0\n.section .text.far,\"ax\"\n.globl far\n.type far,%function\nfar: add x3, x3, #1\n  ret\n\
         .section .note.gnu.property,\"a\"\n.p2align 3\n.word 4, 16, 5\n.asciz \"GNU\"\n.word 0xc0000000, 4, 1, 0\n",
    )
    .unwrap();
    std::fs::write(
        t.path("gap.ld"),
        "ENTRY(_start)\nSECTIONS {\n . = 0x400000;\n .text : {\n  *(.text)\n  . += 0x8000000;\n  *(.text.far)\n }\n}\n",
    )
    .unwrap();
    output_ok(Command::new("aarch64-linux-gnu-as").current_dir(t.dir.path()).args(["pad.s", "-o", "pad.o"]), "as");
    for personality in ["--personality=gnu", "--personality=lld"] {
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args([personality, "-static", "-T", "gap.ld", "pad.o", "-o"])
                .arg(&exe),
            "bald",
        );
        let status = Command::new("qemu-aarch64-static").args(["-cpu", "max"]).arg(&exe).status().unwrap();
        assert_eq!(status.code(), Some(41), "{personality}");
        std::fs::remove_file(&exe).unwrap();
    }
}
