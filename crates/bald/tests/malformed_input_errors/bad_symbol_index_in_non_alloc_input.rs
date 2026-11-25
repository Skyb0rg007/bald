#![cfg(target_os = "linux")]
//! A relocation naming a symbol index past the symbol table, in an input
//! section that is not allocated, is malformed input: reported, not a panic
//! in an architecture's scan (AArch64's GOT relaxation read the symbol first).

use bald_test_support_base::bald_executable;
use std::process::Command;

fn word(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len].iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b))
}

#[test]
fn bad_symbol_index_in_non_alloc_input_is_reported() {
    let dir = std::env::temp_dir().join(format!("bald-bad-symidx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("a.s"),
        ".text\n.globl f\nf: adrp x0, :got:v\nldr x0, [x0, :got_lo12:v]\nret\n.data\n.globl v\nv: .quad 1\n",
    )
    .unwrap();
    let out = Command::new("llvm-mc")
        .current_dir(&dir)
        .args(["-triple=aarch64-linux-gnu", "-filetype=obj", "a.s", "-o", "a.o"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut bytes = std::fs::read(dir.join("a.o")).unwrap();
    let (shoff, shentsize, shnum) =
        (word(&bytes, 0x28, 8) as usize, word(&bytes, 0x3a, 2) as usize, word(&bytes, 0x3c, 2) as usize);
    let header = |i: usize| shoff + i * shentsize;
    // The RELA section for .text: make .text unallocated and its first
    // relocation name symbol 0xff000013.
    let rela =
        (0..shnum).find(|&i| word(&bytes, header(i) + 4, 4) == 4 && word(&bytes, header(i) + 0x2c, 4) != 0).unwrap();
    let target = word(&bytes, header(rela) + 0x2c, 4) as usize;
    bytes[header(target) + 8..header(target) + 16].copy_from_slice(&0x80u64.to_le_bytes());
    let first = word(&bytes, header(rela) + 0x18, 8) as usize;
    bytes[first + 12..first + 16].copy_from_slice(&0xff00_0013u32.to_le_bytes());
    std::fs::write(dir.join("bad.o"), bytes).unwrap();
    std::fs::write(dir.join("b.s"), ".text\n.globl g\ng: ret\n").unwrap();
    assert!(
        Command::new("llvm-mc")
            .current_dir(&dir)
            .args(["-triple=aarch64-linux-gnu", "-filetype=obj", "b.s", "-o", "b.o"])
            .status()
            .unwrap()
            .success()
    );
    for personality in ["--personality=gnu", "--personality=lld"] {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .env("RUST_BACKTRACE", "0")
            .args([personality, "-shared", "b.o", "bad.o", "-o", "out.so"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("bad symbol index") && !stderr.contains("panicked"),
            "{stderr}"
        );
    }
}
