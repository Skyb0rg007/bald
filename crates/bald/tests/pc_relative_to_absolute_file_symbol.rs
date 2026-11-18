#![cfg(target_os = "linux")]
//! A PC-relative relocation against an absolute local symbol has no value a
//! position-independent output can hold; GNU ld and lld refuse it whatever
//! the symbol's type, an STT_FILE one with a value included.

use bald_test_support_base::bald_executable;
use std::process::Command;

fn word(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len].iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b))
}

/// Make local `name` an absolute STT_FILE symbol valued 0x1234.
fn make_absolute_file_symbol(bytes: &mut [u8], name: &[u8]) {
    let (shoff, shentsize, shnum) =
        (word(bytes, 0x28, 8) as usize, word(bytes, 0x3a, 2) as usize, word(bytes, 0x3c, 2) as usize);
    let header = |i: usize| shoff + i * shentsize;
    let symtab = (0..shnum).find(|&i| word(bytes, header(i) + 4, 4) == 2).unwrap();
    let strtab = word(bytes, header(word(bytes, header(symtab) + 0x28, 4) as usize) + 0x18, 8) as usize;
    let (offset, size) =
        (word(bytes, header(symtab) + 0x18, 8) as usize, word(bytes, header(symtab) + 0x20, 8) as usize);
    for at in (offset..offset + size).step_by(24) {
        let start = strtab + word(bytes, at, 4) as usize;
        if bytes[start..].starts_with(name) && bytes[start + name.len()] == 0 {
            bytes[at + 4] = 4; // STB_LOCAL, STT_FILE
            bytes[at + 6..at + 8].copy_from_slice(&0xfff1u16.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&0x1234u64.to_le_bytes());
            return;
        }
    }
    panic!("no symbol");
}

#[test]
fn pc_relative_to_absolute_file_symbol_is_refused_in_pic() {
    let dir = std::env::temp_dir().join(format!("bald-abs-file-sym-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("a.s"),
        ".globl f\n.text\nf: ret\nloc: ret\n.section .text.x,\"ax\"\n.reloc ., R_X86_64_PLT32, loc\n.long 0\n",
    )
    .unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["a.s", "-o", "a.o"]).status().unwrap().success());
    let mut bytes = std::fs::read(dir.join("a.o")).unwrap();
    make_absolute_file_symbol(&mut bytes, b"loc");
    std::fs::write(dir.join("p.o"), bytes).unwrap();
    for personality in ["--personality=gnu", "--personality=lld"] {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([personality, "-shared", "p.o", "-o", "out.so"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("cannot refer to absolute symbol `loc`"),
            "{personality}: {stderr}"
        );
    }
}
