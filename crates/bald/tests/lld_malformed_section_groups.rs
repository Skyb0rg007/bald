#![cfg(target_os = "linux")]
//! lld reads an `SHT_GROUP` as an array of 4-byte words and rejects other
//! entry sizes, partial words, an empty group and an unknown flag word.
//! LLD-mode bald accepted all four in a final link.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

/// The file offset of the first `SHT_GROUP` section header.
fn group_header(bytes: &[u8]) -> usize {
    let word = |at: usize, len: usize| bytes[at..at + len].iter().rev().fold(0usize, |v, b| v << 8 | usize::from(*b));
    let (shoff, shentsize, shnum) = (word(0x28, 8), word(0x3a, 2), word(0x3c, 2));
    (0..shnum).map(|i| shoff + i * shentsize).find(|&at| word(at + 4, 4) == 17).unwrap()
}

#[test]
fn malformed_groups_are_rejected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "g.s",
        ".globl _start\n_start: ret\n.section .text.f,\"axG\",@progbits,f,comdat\n.globl f\nf: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let original = std::fs::read(&object).unwrap();
    let header = group_header(&original);
    let set = |bytes: &mut Vec<u8>, at: usize, value: u64| bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    let offset = u64::from_le_bytes(original[header + 24..header + 32].try_into().unwrap()) as usize;
    let mut cases: Vec<(Vec<u8>, &str)> = Vec::new();
    let mut entsize = original.clone();
    set(&mut entsize, header + 56, 0);
    cases.push((entsize, "has invalid sh_entsize: expected 4, but got 0"));
    let mut partial = original.clone();
    set(&mut partial, header + 32, 7);
    cases.push((partial, "which is not a multiple of its sh_entsize (4)"));
    let mut empty = original.clone();
    set(&mut empty, header + 32, 0);
    cases.push((empty, "empty SHT_GROUP"));
    let mut flags = original.clone();
    flags[offset] = 2;
    cases.push((flags, "unsupported SHT_GROUP format"));
    for (bytes, error) in cases {
        std::fs::write(&object, &bytes).unwrap();
        let (_, output) = t.link(&["--personality=lld"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{error}");
        assert!(stderr.contains(error), "{error}: {stderr}");
    }
    std::fs::write(&object, &original).unwrap();
    t.link_ok(&["--personality=lld"]);
}
