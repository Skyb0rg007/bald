#![cfg(target_os = "linux")]
//! Audit 34, MERGERUN (round 14, strict criteria): run-time correctness of
//! `SHF_MERGE` strings and constants. Generated programs reference merged
//! pieces through section symbols with addends (into the middle of strings,
//! the byte before a piece), local and global symbols, the GOT and data
//! words, with entry sizes 1/2/4/8/16/32, mixed alignments, embedded NULs,
//! identically filled sections under different names, scripts placing them
//! in different output sections, 256+ sections (whole-section dedup), `-r`
//! outputs linked again by every linker, `--gc-sections`, `--icf=all`, `-O2`,
//! RELR, the link cache and `--emit-relocs`; x86-64 natively and i386,
//! AArch64, RISC-V 64, ARM, ppc64le and s390x under qemu-user, against GNU ld
//! 2.44 and LLD 23.1.1. Each test is a minimized divergence.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn asm(&self, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", "x86_64-linux-gnu", &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    fn link(&self, args: &[&str]) -> Output {
        let out = Command::new(self.path("ld.lld"))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "ld.lld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out
    }
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(d[o..o + 2].try_into().unwrap())
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// Every `R_X86_64_64` / `R_X86_64_PC32` record that `--emit-relocs` kept
/// for an allocated section, as (place, symbol index, S + A - (P if PC),
/// value the field actually holds).
fn emitted_relocations(elf: &[u8]) -> Vec<(u64, u32, i64, i64)> {
    let shoff = u64_at(elf, 0x28) as usize;
    let shnum = u16_at(elf, 0x3c) as usize;
    let shdr = |i: usize| shoff + i * 64;
    let sections: Vec<(u32, u64, u64, u64, u64, u32, u32)> = (0..shnum)
        .map(|i| {
            let h = shdr(i);
            (
                u32_at(elf, h + 4),
                u64_at(elf, h + 8),
                u64_at(elf, h + 16),
                u64_at(elf, h + 24),
                u64_at(elf, h + 32),
                u32_at(elf, h + 40),
                u32_at(elf, h + 44),
            )
        })
        .collect();
    let read = |addr: u64, n: usize| -> Option<&[u8]> {
        sections.iter().find(|s| s.0 != 8 && s.2 != 0 && s.2 <= addr && addr + n as u64 <= s.2 + s.4).map(|s| {
            let at = (s.3 + addr - s.2) as usize;
            &elf[at..at + n]
        })
    };
    let mut out = Vec::new();
    for &(sh_type, _, _, offset, size, link, info) in &sections {
        if sh_type != 4 || sections[info as usize].1 & 2 == 0 {
            continue;
        }
        let symtab = sections[link as usize];
        for k in 0..(size / 24) as usize {
            let r = offset as usize + k * 24;
            let (place, r_info, addend) = (u64_at(elf, r), u64_at(elf, r + 8), u64_at(elf, r + 16) as i64);
            let sym = (r_info >> 32) as u32;
            let value = u64_at(elf, symtab.3 as usize + sym as usize * 24 + 8) as i64;
            match r_info as u32 {
                1 => out.push((place, sym, value.wrapping_add(addend), u64_at(read(place, 8).unwrap(), 0) as i64)),
                2 => out.push((
                    place,
                    sym,
                    value.wrapping_add(addend).wrapping_sub(place as i64),
                    i32::from_le_bytes(read(place, 4).unwrap().try_into().unwrap()) as i64,
                )),
                _ => {}
            }
        }
    }
    out
}

/// Severity: wrong-output (emitted relocation records name no symbol).
/// Category C.
///
/// Reference: LLD 23.1.1 `--emit-relocs` keeps a relocation against a merged
/// piece as `.rodata + offset` (or against the kept local symbol): its
/// `addSectionSymbols` gives every output section holding a non-synthetic
/// or a merge input section an `STT_SECTION` symbol, and the record's S + A
/// is the address the link wrote. GNU ld 2.44 and bald's GNU mode do the
/// same (`.rodata + 2`). Consumers of `--emit-relocs` outputs re-apply or
/// rebase these records after the link: post-link optimizers and the Linux
/// x86 `relocs` tool, which builds the KASLR relocation table from them and
/// skips records whose symbol is `STN_UNDEF`, leaving such pointers
/// unrelocated.
///
/// Repro: `.rodata` filled only by `SHF_MERGE` inputs (`.rodata.str1.1`,
/// `.rodata.cst8`); `ld.lld --emit-relocs` writes every record into it with
/// symbol 0 and the offset inside `.rodata` as addend (`R_X86_64_64 0 + 8`,
/// `R_X86_64_PC32 0 + 2`), so S + A is a small absolute number, not the
/// string's address. The test runs the program (it works: the bytes are
/// right) and then checks each record's S + A against the field.
///
/// Offender: crates/bald-layout-assign-relocs/src/lib.rs `build`,
/// `named_sec` (`!lld || osec.inputs.any()`): a merge-only output section
/// has no hosted inputs, so in ld.lld mode it gets no section symbol and
/// `section_sym[..]` stays 0 for the merged-piece records. Regression from
/// 5859016e5e (the A34-SYMVAL-10 repair).
#[test]
fn a34_mergerun_01_lld_emit_relocs_into_merge_only_section_name_the_section() {
    let case = Case::new();
    let obj = case.asm(
        "merge",
        r#"
.section .rodata.str1.1,"aMS",@progbits,1
.Lhello: .asciz "hello"
.Lworld: .asciz "world\n"
.section .rodata.cst8,"aM",@progbits,8
.Lk: .quad 0x1122334455667788
.text
.globl _start
_start:
 leaq .Lworld(%rip), %rsi
 movq .Lk(%rip), %rbx
 movl $1, %eax
 movl $1, %edi
 movl $6, %edx
 syscall
 movq ptrs+8(%rip), %rsi
 movl $1, %eax
 movl $1, %edi
 movl $4, %edx
 syscall
 movl $60, %eax
 xorl %edi, %edi
 syscall
.data
.globl ptrs
ptrs: .quad .Lhello
 .quad .Lworld+2
"#,
    );
    case.link(&["--emit-relocs", "-o", "prog", &obj]);
    let run = Command::new(case.path("prog")).output().unwrap();
    assert!(run.status.success(), "{run:?}");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "world\nrld\n");

    let elf = std::fs::read(case.path("prog")).unwrap();
    let records = emitted_relocations(&elf);
    assert_eq!(records.len(), 5, "{records:x?}");
    for (place, sym, computed, field) in records {
        assert!(sym != 0, "record at {place:#x} names STN_UNDEF (S + A = {computed:#x}, field {field:#x})");
        assert_eq!(computed, field, "record at {place:#x}: S + A does not give the linked value");
    }
}
