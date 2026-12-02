#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! One object with thousands of sections and many allocated relocations (a
//! Rust fat-LTO crate) has its garbage-collection edges scanned in parallel
//! chunks. The chunks must give the same output as one worker scanning the
//! sections in order, in either personality.

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::fmt::Write as _;
use std::process::Command;

const FUNCTIONS: usize = 6000;
const CALLS: usize = 25;

/// Even functions call only even functions and odd only odd, so `_start`
/// keeps the even half alive and collection drops the odd half. Each
/// function has an unwind entry, every 25th has link-order metadata,
/// and one section is retained by flag. Its many sections are also
/// classified in parallel chunks.
fn source() -> String {
    let half = FUNCTIONS / 2;
    let mut asm = String::new();
    for index in 0..FUNCTIONS {
        writeln!(asm, ".section .text.f{index},\"ax\",@progbits\n.globl f{index}\nf{index}:\n.cfi_startproc").unwrap();
        for call in 0..CALLS {
            let target = ((index / 2 + call * 37) % half) * 2 + index % 2;
            writeln!(asm, "call f{target}").unwrap();
        }
        asm.push_str("ret\n.cfi_endproc\n");
        if index % 25 == 0 {
            writeln!(asm, ".section .meta.f{index},\"ao\",@progbits,.text.f{index}\n.quad f{index}").unwrap();
        }
    }
    asm.push_str(".section .text.kept,\"axR\",@progbits\nkept: ret\n");
    asm.push_str(".text\n.globl _start\n_start: call f0\nret\n");
    asm
}

fn link(t: &TestDir, personality: &str, threads: &str, output: &str) -> Vec<u8> {
    let result = Command::new(bald_bfd_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args([
            "-flavor",
            bald_test_support_drivers::elf_flavor(personality),
            &format!("--threads={threads}"),
            "--no-fork",
        ])
        .args(["--gc-sections", "--eh-frame-hdr", "-o", output, "big.o"])
        .output()
        .expect("run bald");
    assert!(result.status.success(), "bald refused:\n{}", String::from_utf8_lossy(&result.stderr));
    std::fs::read(t.path(output)).unwrap()
}

#[test]
fn parallel_gc_scan_matches_one_worker() {
    if !available("gcc") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("big.s"), source()).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "big.s", "-o", "big.o"]), "gcc -c");
    for personality in ["gnu", "lld"] {
        let whole = link(&t, personality, "1", "whole");
        let shared = link(&t, personality, "8", "shared");
        assert!(whole == shared, "{personality}: parallel gc scan output differs from one worker");
    }
}
