#![cfg(target_os = "linux")]
//! Round-34 audit (round 16, strict criteria) of ld.lld-mode `INSERT` and
//! `OVERWRITE_SECTIONS` reflow (LLDINSERT): random fragments of code,
//! read-only and writable tables, NOBITS buffers, TLS and data commands
//! with header `ALIGN`/`SUBALIGN`, inner `ALIGN`, `. += N`,
//! `ALIGN(CONSTANT(MAXPAGESIZE))`, address expressions, `AT()`, symbol
//! assignments in and between sections, several fragments on the same or
//! adjacent anchors, and `OVERWRITE_SECTIONS` replacements of the built-in
//! sections, combined with `-z separate-code` / `noseparate-code` /
//! `separate-loadable-segments`, `--no-rosegment`, `--image-base`, `-T*`,
//! `--section-start` and `-z max-page-size`, linked by LLD 23.1.1 and by
//! bald as `ld.lld` and run on eight targets. Every test below runs the
//! program it links.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldinsert-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld.lld` symlink to bald.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

/// True when every tool runs; otherwise prints why the test is skipped.
fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: {tool} is not available");
            return false;
        }
    }
    true
}

/// Assembles x86-64 `source` with the host `as`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links with bald run as `ld.lld`.
fn link(dir: &Path, out: &str, args: &[&str]) -> PathBuf {
    let exe = dir.join(out);
    let result = Command::new(bald_bin(dir).join("ld.lld"))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "bald as ld.lld {args:?}: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

/// Severity: wrong-output (category A: wrong run-time value).
///
/// Reference rule: LLD defines `etext`/`_etext` as the end of the last
/// section of the last read-only (non-writable) PT_LOAD
/// (`Writer::setReservedSymbolSections`: "_etext is the first location after
/// the last read-only loadable segment"), and a symbol has one value: the
/// one a data command `QUAD(etext)` stores is the one code reads. With
/// `SECTIONS { .dc : { dcw = .; QUAD(etext) } .ins : { *(.ins) } } INSERT
/// AFTER .data;` the code section `.ins` gets its own R E PT_LOAD after the
/// RW one, so LLD 23.1.1's `etext` is the end of `.ins`: `ins_fn < etext`
/// holds and `dcw == etext`; the program below exits 3 (`-static`), and
/// with `-pie` (where the stored word is the unrelocated link-time value)
/// bit 0 alone, 1.
///
/// Repro: bald as `ld.lld` gives the symbol `etext` the end of the first
/// run of code sections (`.text`), so code placed by `INSERT` lies above
/// `etext` (`-static` and `-pie` exit 0, bit 0 clear), while the script's
/// own evaluation of `etext` (the data command) uses the highest executable
/// section, so in the same image `QUAD(etext)` and the symbol disagree (bit
/// 1 clear). Seen first in random C programs as `QUAD(_etext - S1)` not
/// equal to `_etext - S1` read at run time (x86-64 static, PIE, shared
/// library), and in ~100 programs comparing `_etext` with inserted
/// sections' bounds (x86-64, AArch64, RISC-V; `INSERT AFTER .rodata`, `AFTER
/// .data`, `BEFORE .bss`, ...; glibc C programs report `(char *)ins_fn <
/// etext` as 0 where LLD reports 1).
///
/// Offender: `crates/bald-layout-assign-symbols/src/prep.rs` `exec_end`
/// ("the last of the first run of code sections", used for ld.lld mode too)
/// and `crates/bald-layout-script-bounds/src/lib.rs` `Bound::ExecEnd` (the
/// highest-ending executable section): neither is LLD's last read-only
/// PT_LOAD end, and they disagree with each other once `INSERT` places code
/// after a writable segment.
#[test]
fn a34_lldinsert_01_etext_ends_last_readonly_load_after_insert() {
    if !have(&["as"]) {
        return;
    }
    let dir = scratch("01");
    let obj = assemble(
        &dir,
        "e",
        ".globl _start\n.text\n_start:\n  xor %edi, %edi\n  lea ins_fn(%rip), %rax\n  lea etext(%rip), %rdx\n\
         cmp %rdx, %rax\n  jae 1f\n  or $1, %edi\n1:\n  cmp dcw(%rip), %rdx\n  jne 2f\n  or $2, %edi\n2:\n\
         call ins_fn\n  mov $60, %eax\n  syscall\n.section .ins,\"ax\",@progbits\n.globl ins_fn\nins_fn:\n  ret\n\
         .data\n.quad 1\n",
    );
    std::fs::write(
        dir.join("i.ld"),
        "SECTIONS { .dc : { dcw = .; QUAD(etext) } .ins : { *(.ins) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    let o = obj.to_str().unwrap();
    let static_exe = link(&dir, "s.out", &["-static", o, "-T", "i.ld"]);
    let pie = link(&dir, "p.out", &["-pie", o, "-T", "i.ld"]);
    let got = (exit_code(&static_exe), exit_code(&pie));
    assert_eq!(
        got,
        (Some(3), Some(1)),
        "ins_fn < etext and QUAD(etext) == etext (LLD 23: -static exits 3, -pie exits 1)"
    );
}
