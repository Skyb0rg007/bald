#![cfg(target_os = "linux")]
//! Round-34 audit of whole-linker crashes (PANICHUNT): panics, debug-build
//! overflow, internal-invariant errors, compared against GNU ld 2.44 and
//! LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-panichunt-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, attrs: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple, &format!("-mattr={attrs}")])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Severity: crash (debug-build "attempt to subtract with overflow").
/// Reference: GNU ld 2.44 and LLD 23 both link the object below (exit 0):
/// an `R_RISCV_ALIGN` whose padding starts inside a relaxed-away
/// `%tprel_add` instruction is not refused by either of them.
/// Repro: `lui %tprel_hi(x)` (RELAX), eight `c.nop`s, `add ..., %tprel_add(x)`
/// (RELAX) at 0x14, `.balign 8`; the ALIGN record is patched to offset 0x16
/// with addend 2, i.e. the second half of the deleted `add`. The planner's
/// overlap check (`off < deleted`) compares against the total deleted byte
/// count rather than the end of the last deletion, so it passes.
/// `SectionDels::remap` is not monotonic inside a deleted range
/// (remap(0x16) = 0x12 but remap(0x18) = 0x10), so `end - start` underflows.
/// Offender: `crates/bald-output-apply-riscv64/src/lib.rs` `apply_section`
/// (R_RISCV_ALIGN arm, `end - start < n`); the weak overlap check is in
/// `crates/bald-layout-relax/src/lib.rs` `Section::plan`.
#[test]
fn a34_panichunt_01_riscv_align_inside_deleted_tprel_add_does_not_panic() {
    if Command::new("llvm-mc").arg("--version").output().is_err() {
        return;
    }
    let dir = scratch("01");
    let obj = assemble(
        &dir,
        "riscv64",
        "+c,+relax",
        "t",
        "  .text\n  .globl _start\n_start:\n  lui a0, %tprel_hi(x)\n  .option norelax\n  .rept 8\n  nop\n  .endr\n  \
         .option relax\n  add a0, a0, tp, %tprel_add(x)\n  .balign 8\n  lw a0, 0(a0)\n  \
         .section .tbss,\"awT\",@nobits\n  .globl x\nx: .word 0\n",
    );
    let mut b = std::fs::read(&obj).unwrap();
    let shoff = u64_at(&b, 0x28) as usize;
    let shnum = u16_at(&b, 0x3c) as usize;
    let rela = (0..shnum).map(|i| shoff + i * 64).find(|&h| u32_at(&b, h + 4) == 4).expect("no SHT_RELA");
    let (off, size) = (u64_at(&b, rela + 24) as usize, u64_at(&b, rela + 32) as usize);
    let align =
        (off..off + size).step_by(24).find(|&r| u64_at(&b, r + 8) & 0xffff_ffff == 43).expect("no R_RISCV_ALIGN");
    assert_eq!(u64_at(&b, align), 0x18, "unexpected assembler layout");
    b[align..align + 8].copy_from_slice(&0x16u64.to_le_bytes());
    b[align + 16..align + 24].copy_from_slice(&2i64.to_le_bytes());
    std::fs::write(&obj, &b).unwrap();
    for personality in ["ld", "ld.lld"] {
        let out = Command::new(driver(&dir, personality))
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .env("RUST_BACKTRACE", "0")
            .args(["t.o", "-o", "t.out"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "bald as {personality} panicked: {stderr}");
        assert!(out.status.success(), "bald as {personality} refused a link both references accept: {stderr}");
    }
}
