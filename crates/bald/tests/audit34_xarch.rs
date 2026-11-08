#![cfg(target_os = "linux")]
//! Round-34 audit: whole-program runtime differential testing on non-x86-64
//! ELF targets (qemu-user runs of random multi-file programs linked by bald
//! and by LLD 23 / GNU ld). Each test is the minimized form of a divergence.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str], objs: &[&Path], out: &Path) -> Output {
    Command::new(driver(dir, flavor)).env("BALD_CACHE", "0").args(args).args(objs).arg("-o").arg(out).output().unwrap()
}

/// The address of `name` in `image`'s symbol table.
fn symbol(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.ends_with(&format!(" {name}"))).unwrap_or_else(|| panic!("no {name}: {text}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Links `obj` with both personalities and checks that `al`, the first
/// symbol of a 64-byte-aligned input section placed after a range-extension
/// thunk group, keeps its alignment.
fn check_alignment_after_thunks(triple: &str, source: &str) {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skip: llvm-mc or llvm-nm unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(dir.path(), triple, "far", source);
    for flavor in ["ld.lld", "ld"] {
        let out = dir.path().join(format!("far-{flavor}"));
        let result = link(dir.path(), flavor, &["-static", "-e", "_start"], &[&obj], &out);
        assert!(result.status.success(), "{flavor}: {}", String::from_utf8_lossy(&result.stderr));
        let al = symbol(&out, "al");
        assert_eq!(al % 64, 0, "{flavor}: `.text.al` (sh_addralign 64) placed at {al:#x}, after the thunk group");
        std::fs::remove_file(&out).unwrap();
    }
}

/// Severity: wrong-output (input section alignment violated; on POWER10 a
/// prefixed instruction then crosses a 64-byte boundary and the program dies
/// with an alignment interrupt), medium.
///
/// Reference: every linker places each input section at an address that is a
/// multiple of its `sh_addralign` (gABI). LLD 23 inserts thunk sections as
/// ordinary input sections and reassigns addresses, so later sections stay
/// aligned; GNU ld sizes stub sections and re-lays out. Both put `al` below
/// at a multiple of 64.
///
/// Repro: ppc64le object with `_start: bl far; nop; bl far2; nop` in `.text`,
/// a 32 MiB `.text.pad`, then `.text.far` / `.text.far2` each `.p2align 6`;
/// `ld.lld -static -e _start` → LLD 23: `far` = 0x12010200, `far2` =
/// 0x12010240. bald (both personalities): two 16-byte long-branch stubs after
/// `_start` and `far` = 0x12010060 (32 mod 64). Found as a qemu-ppc64
/// "Unknown exception 0x5" (alignment) in a `-mcpu=pwr10` function whose
/// `pli` straddled a 64-byte line; the same shift misaligns Thumb sections
/// after ARM veneers (`far` = 0x01120064).
///
/// Offending code: `bald-layout-veneer` `Islands::apply` shifts every
/// following placement by the raw prefix sum of thunk group bytes
/// (`bald-veneer-calls` `group_bytes`: slot count * stride, plus 4 for an odd
/// phase) without rounding to the alignment of the input sections that follow.
#[test]
fn ppc64_sections_after_long_branch_stubs_keep_their_alignment() {
    check_alignment_after_thunks(
        "powerpc64le-linux-gnu",
        ".abiversion 2\n.text\n.globl _start\n_start:\n bl al\n nop\n blr\n\
         .section .text.pad,\"ax\",@progbits\n.space 0x2000000\n\
         .section .text.al,\"ax\",@progbits\n.p2align 6\n.globl al\nal: blr\n",
    );
}

/// Severity: wrong-output (input section alignment violated), medium. Same
/// root cause as `ppc64_sections_after_long_branch_stubs_keep_their_alignment`
/// (`bald-layout-veneer` `Islands::apply`), on ARM.
///
/// Repro: Thumb `_start: bl al; bx lr`, a 17 MiB `.text.pad`, then a
/// `.p2align 6` `.text.al`; LLD 23 / GNU ld put `al` at a multiple of 64,
/// bald at 4 mod 64 behind its Thumb/ARM veneer pair.
#[test]
fn arm_sections_after_veneers_keep_their_alignment() {
    check_alignment_after_thunks(
        "thumbv7a-linux-gnueabi",
        ".syntax unified\n.thumb\n.text\n.globl _start\n.type _start,%function\n.thumb_func\n_start:\n bl al\n bx lr\n\
         .section .text.pad,\"ax\",%progbits\n.space 0x1100000\n\
         .section .text.al,\"ax\",%progbits\n.p2align 6\n.globl al\n.type al,%function\n.thumb_func\nal: bx lr\n",
    );
}
