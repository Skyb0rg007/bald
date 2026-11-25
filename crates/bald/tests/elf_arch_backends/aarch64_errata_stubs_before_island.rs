#![cfg(target_os = "linux")]
//! Under a linker script whose input sections a gap separates, an erratum
//! workaround's stubs go after the input section holding the site, and the
//! veneer island at that section's end must go past them. bald put the
//! island at the section's end, under the stubs, which then overwrote the
//! veneer: `bl far` ran the stub and the program looped forever.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn erratum_stubs_and_a_veneer_island_do_not_overlap() {
    if !available("aarch64-linux-gnu-as") || !available("qemu-aarch64-static") {
        eprintln!("skipping: aarch64 assembler or qemu missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("e.s"),
        ".text\n.globl _start\n.type _start,%function\n_start:\n  mov x3, #40\n  mov x4, #1\n  mov x5, #1\n  ldr x1, [sp]\n\
         \x20 madd x3, x4, x5, x3\n  bl far\n  mov x0, x3\n  mov x8, #93\n  svc #0\n\
         .section .text.far,\"ax\"\n.globl far\n.type far,%function\nfar: add x3, x3, #1\n  ret\n",
    )
    .unwrap();
    std::fs::write(
        t.path("gap.ld"),
        "ENTRY(_start)\nSECTIONS {\n . = 0x400000;\n .text : {\n  *(.text)\n  . += 0x8000000;\n  *(.text.far)\n }\n}\n",
    )
    .unwrap();
    output_ok(Command::new("aarch64-linux-gnu-as").current_dir(t.dir.path()).args(["e.s", "-o", "e.o"]), "as");
    for personality in ["--personality=gnu", "--personality=lld"] {
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args([personality, "-static", "-T", "gap.ld", "--fix-cortex-a53-835769", "e.o", "-o"])
                .arg(&exe),
            "bald",
        );
        let status = Command::new("timeout").args(["20", "qemu-aarch64-static"]).arg(&exe).status().unwrap();
        assert_eq!(status.code(), Some(42), "{personality}");
        std::fs::remove_file(&exe).unwrap();
    }
}
