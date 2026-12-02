#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! One object's huge debug section is written in shares by several workers
//! (a Rust fat-LTO crate's `.debug_info`). The shares must give the same
//! bytes as one worker writing the section whole, in either personality,
//! including words against discarded functions and merged strings.

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::fmt::Write as _;
use std::process::Command;

const FUNCTIONS: usize = 100_000;

/// An object whose `.debug_info` holds two relocations per function: an
/// absolute word naming the function (most are collected) and a 32-bit
/// reference into merged `.debug_str`.
fn source() -> String {
    let mut asm = String::new();
    for index in 0..FUNCTIONS {
        writeln!(asm, ".section .text.f{index},\"ax\",@progbits\n.globl f{index}\nf{index}: ret").unwrap();
    }
    asm.push_str(".section .debug_str,\"MS\",@progbits,1\n");
    for index in 0..FUNCTIONS {
        writeln!(asm, ".Ls{index}: .asciz \"name{}\"", index % 1000).unwrap();
    }
    asm.push_str(".section .debug_info,\"\",@progbits\n");
    for index in 0..FUNCTIONS {
        writeln!(asm, ".quad f{index}\n.long .Ls{index}").unwrap();
    }
    asm.push_str(".text\n.globl _start\n_start: call f0\ncall f99999\nret\n");
    asm
}

fn link(t: &TestDir, personality: &str, threads: &str, gc: bool, output: &str) -> Vec<u8> {
    let result = Command::new(bald_bfd_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args([
            "-flavor",
            bald_test_support_drivers::elf_flavor(personality),
            &format!("--threads={threads}"),
            "--no-fork",
        ])
        .args(gc.then_some("--gc-sections"))
        .args(["-o", output, "big.o"])
        .output()
        .expect("run bald");
    assert!(result.status.success(), "bald refused:\n{}", String::from_utf8_lossy(&result.stderr));
    std::fs::read(t.path(output)).unwrap()
}

#[test]
fn shared_debug_section_matches_one_writer() {
    if !available("gcc") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("big.s"), source()).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "big.s", "-o", "big.o"]), "gcc -c");
    // Collected functions take the tombstone paths, live ones the direct word.
    for (personality, gc) in [("gnu", true), ("lld", true), ("gnu", false), ("lld", false)] {
        let whole = link(&t, personality, "1", gc, "whole");
        let shared = link(&t, personality, "8", gc, "shared");
        assert!(whole == shared, "{personality} (gc {gc}): split debug relocation writes differ from one writer");
    }
}
