#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::fmt::Write as _;
use std::process::Command;

const FUNCTIONS: usize = 1200;
const CALLS: usize = 60;

fn source() -> String {
    let mut asm = String::new();
    for index in 0..FUNCTIONS {
        writeln!(asm, ".section .text.f{index},\"ax\",@progbits\n.globl f{index}\nf{index}:").unwrap();
        for call in 0..CALLS {
            writeln!(asm, "call f{}", (index + call + 1) % FUNCTIONS).unwrap();
        }
        asm.push_str("ret\n");
    }
    asm.push_str(".text\n.globl _start\n_start: call f0\nret\n");
    asm
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], at: usize) -> usize {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
}

fn header(object: &[u8], wanted: &str) -> usize {
    let (shoff, count, names) = (u64_at(object, 0x28), u16_at(object, 0x3C), u16_at(object, 0x3E));
    let strtab = u64_at(object, shoff + names * 64 + 24);
    (0..count)
        .map(|index| shoff + index * 64)
        .find(|&at| {
            let name = strtab + u32_at(object, at) as usize;
            let end = object[name..].iter().position(|&byte| byte == 0).unwrap();
            &object[name..name + end] == wanted.as_bytes()
        })
        .unwrap_or_else(|| panic!("no section {wanted}"))
}

/// Point the first relocation of `.rela.text.f{index}` at a missing symbol.
fn break_symbol(object: &mut [u8], index: usize) {
    let rela = u64_at(object, header(object, &format!(".rela.text.f{index}")) + 24);
    object[rela + 12..rela + 16].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
}

/// Unlink `.rela.text.f{index}` from the symbol table.
fn break_header(object: &mut [u8], index: usize) {
    let at = header(object, &format!(".rela.text.f{index}"));
    object[at + 40..at + 44].copy_from_slice(&0u32.to_le_bytes());
}

fn refusal(t: &TestDir, object: &[u8], threads: &str) -> String {
    refusal_with(t, object, threads, &[])
}

fn refusal_with(t: &TestDir, object: &[u8], threads: &str, extra: &[&str]) -> String {
    std::fs::write(t.path("bad.o"), object).unwrap();
    let result = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["-flavor", "ld.bfd", &format!("--threads={threads}"), "--no-fork", "-o", "out"])
        .args(extra)
        .arg("bad.o")
        .output()
        .expect("run bald");
    assert!(!result.status.success(), "bald accepted a broken object");
    String::from_utf8_lossy(&result.stderr).into_owned()
}

#[test]
fn first_broken_table_is_reported() {
    if !available("gcc") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("big.s"), source()).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "big.s", "-o", "big.o"]), "gcc -c");
    let object = std::fs::read(t.path("big.o")).unwrap();
    let symbol = "relocation references symbol 16777215";
    let unlinked = "does not link to the object's symbol table";
    // (broken symbol table, unlinked table, expected diagnostic)
    for (bad_symbol, bad_header, expected) in [
        (Some(500), Some(900), symbol),
        (Some(900), Some(500), unlinked),
        (Some(1100), None, symbol),
        (None, Some(7), unlinked),
    ] {
        let mut broken = object.clone();
        if let Some(index) = bad_symbol {
            break_symbol(&mut broken, index);
        }
        if let Some(index) = bad_header {
            break_header(&mut broken, index);
        }
        for threads in ["1", "8"] {
            let stderr = refusal(&t, &broken, threads);
            assert!(
                stderr.contains(expected),
                "symbol {bad_symbol:?}, header {bad_header:?}, threads {threads}: expected {expected:?}, got:\n{stderr}"
            );
        }
    }
}

/// With --gc-sections the GC precompute proves allocated tables instead of
/// the parse; it must still refuse them, the first in section order first.
#[test]
fn gc_links_refuse_broken_tables() {
    if !available("gcc") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("big.s"), source()).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "big.s", "-o", "big.o"]), "gcc -c");
    let object = std::fs::read(t.path("big.o")).unwrap();
    let mut broken = object.clone();
    break_symbol(&mut broken, 700);
    break_symbol(&mut broken, 300);
    for threads in ["1", "8"] {
        let stderr = refusal_with(&t, &broken, threads, &["--gc-sections", "-e", "_start"]);
        assert!(stderr.contains("relocation references symbol 16777215"), "threads {threads}: got:\n{stderr}");
    }
}
