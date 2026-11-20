//! lld-link applies `/aligncomm` only to a live common symbol: a `.comm`
//! copy another object's definition replaced keeps its own alignment, so
//! it does not move the data after it.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    let output = Command::new("llvm-mc")
        .current_dir(t.dir.path())
        .args(["-filetype=obj", "-triple", "x86_64-pc-windows-msvc", &format!("{name}.s")])
        .args(["-o", &format!("{name}.obj")])
        .output()
        .unwrap();
    assert!(output.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn lld_link_aligncomm_skips_a_replaced_common() {
    if !tools() {
        return;
    }
    let t = P::new();
    assemble(
        &t,
        "a",
        ".text\n.globl start\nstart:\nmovq x(%rip), %rax\nmovq y(%rip), %rax\nret\n.comm x, 4, 2\n.comm y, 4, 2\n",
    );
    assemble(&t, "b", ".data\n.globl x\nx: .quad 1\n");
    let output = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["-flavor", "link", "--no-fork", "/entry:start", "/subsystem:console", "/nodefaultlib"])
        .args(["a.obj", "b.obj", "/aligncomm:x,12", "/out:out.exe"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let bytes = std::fs::read(t.path("out.exe")).unwrap();
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let half = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let coff = word(0x3c) + 4;
    let table = coff + 20 + half(coff + 16);
    let data = (0..half(coff + 2)).map(|index| table + index * 40).find(|&at| &bytes[at..at + 5] == b".data").unwrap();
    // LLD 23: `x` from b.obj, `y` right after it; no 4 KiB-aligned dead copy.
    assert_eq!(word(data + 8), 0x10, ".data VirtualSize");
}
