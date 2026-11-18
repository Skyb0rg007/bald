#![cfg(target_os = "linux")]
//! `.symtab`'s `sh_info` is the index of its first non-local symbol. GNU
//! ld 2.44 and lld refuse a local symbol past it, and lld a global before
//! it, rather than mistake one for the other.

use bald_test_support_base::bald_executable;
use std::process::Command;

/// Set the `.symtab` header's `sh_info` of an ELF64 little-endian object.
fn set_symtab_info(bytes: &mut [u8], info: u32) {
    let word = |at: usize, len: usize| bytes[at..at + len].iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b));
    let (shoff, shentsize, shnum) = (word(0x28, 8) as usize, word(0x3a, 2) as usize, word(0x3c, 2) as usize);
    let header = (0..shnum).map(|i| shoff + i * shentsize).find(|&at| word(at + 4, 4) == 2).unwrap();
    bytes[header + 0x2c..header + 0x30].copy_from_slice(&info.to_le_bytes());
}

#[test]
fn symtab_bindings_must_respect_sh_info() {
    let dir = std::env::temp_dir().join(format!("bald-symtab-shinfo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.s"), "loc1: ret\nloc2: ret\n.globl g\ng: call loc1\ncall loc2\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["a.s", "-o", "a.o"]).status().unwrap().success());
    let original = std::fs::read(dir.join("a.o")).unwrap();
    let link = |personality: &str, info: u32| {
        let mut bytes = original.clone();
        set_symtab_info(&mut bytes, info);
        std::fs::write(dir.join("p.o"), bytes).unwrap();
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([personality, "-shared", "p.o", "-o", "out.so"])
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    for personality in ["--personality=gnu", "--personality=lld"] {
        let (ok, stderr) = link(personality, 1);
        assert!(!ok && stderr.contains("local symbol at index 1 (>= sh_info of 1)"), "{personality}: {stderr}");
    }
    // a.o's symbols: null, loc1, loc2, g; g at index 3.
    let (ok, stderr) = link("--personality=lld", 4);
    assert!(!ok && stderr.contains("non-local symbol (3) found at index < .symtab's sh_info (4)"), "{stderr}");
}
