#![cfg(target_os = "linux")]
//! Audit 34, CROSSRAND (round 18, strict criteria): randomly generated
//! multi-module C/C++ programs (an executable, two shared libraries, a
//! `dlopen`ed plugin and an archive) built by the targets' GCC 13/14 cross
//! compilers, linked by bald in both personalities, GNU ld 2.42 and LLD 23,
//! as `-no-pie`, `-pie`, `-static-pie` and `-static`, and run under
//! qemu-user with the glibc 2.39 cross sysroots. Each test here is a
//! minimized divergence that needs only LLVM MC and qemu-user.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str, arg: &str) -> bool {
    Command::new(tool).arg(arg).output().is_ok_and(|o| o.status.success())
}

/// bald under `name` (`ld` or `ld.lld`), so it takes that personality.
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

/// A Power10 (`-mcpu=power10`, PC-relative) ELFv2 function that does not
/// keep a TOC pointer (`.localentry _start,1`: r2 is neither used nor
/// preserved, here zeroed) and calls the linker-provided `_savegpr0_29`
/// with a plain `R_PPC64_REL24`, as GCC 13's `-Os` prologues do, with
/// 34 MiB of code between the call and the routines.
const PPC64LE_POWER10_SAVEGPR_FAR: &str = "\
\t.abiversion 2
\t.text
\t.globl _start
\t.type _start,@function
_start:
\t.localentry _start,1
\tli 2,0
\tmflr 0
\tbl _savegpr0_29
\tli 0,1
\tli 3,42
\tsc
\t.size _start,.-_start
\t.section .text.pad,\"ax\",@nobits
\t.space 34<<20
";

/// Severity: wrong-output (run time: crash, SIGILL). Category A.
///
/// Reference rule: the ppc64 `_savegpr0_N`/`_restgpr0_N` routines are
/// provided by the linker and GCC calls them with `R_PPC64_REL24` even from
/// Power10 PC-relative code, which keeps no TOC pointer in r2. GNU ld 2.42
/// (and 2.44) places a copy of the routine in the caller's stub group
/// (`0000021f._savegpr0_23`) when it is out of branch range, and LLD 23
/// places the routines next to the code, so neither depends on r2; both
/// programs run and exit 42 under `qemu-ppc64le -cpu power10`.
///
/// Repro: found by the CROSSRAND generator (ppc64le, `-Os`, some objects
/// `-mcpu=power10`, 140 MiB of code between `main` and the end of `.text`):
/// `main` crashed right after the static constructors in both bald
/// personalities, GNU ld 2.42's program ran to the end. Minimized: the
/// object above, linked `-static`. bald (both personalities) appends the
/// routines after all input code and reaches them through a TOC-caller
/// long-branch thunk (`00000000.long_branch._savegpr0_29`:
/// `addis r12,r2,..; addi r12,r12,..; mtctr r12; bctr`), which computes
/// the target from r2; with the caller's r2 not a TOC pointer the thunk
/// jumps to a garbage address (SIGILL / SIGSEGV).
///
/// Offender: the thunk kind chosen for `R_PPC64_REL24` calls in
/// crates/bald-ppc64-calls/src/lib.rs `section_calls` / `plan.thunk_key`
/// (kind 0, r2-relative, written by crates/bald-output-plt-ppc64/src/lib.rs
/// `thunk_code_with_policy_in`) for calls to the save/restore routines
/// appended by crates/bald-ppc64-save-restore (placed after all input
/// sections, so out of range of early callers).
#[test]
fn a34_crossrand_01_ppc64le_power10_far_savegpr_call_does_not_use_r2() {
    if !have("llvm-mc", "--version") {
        eprintln!("skipping: llvm-mc unavailable");
        return;
    }
    if !have("qemu-ppc64le-static", "--version") {
        eprintln!("skipping: qemu-ppc64le-static unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let obj = assemble(d, "powerpc64le-linux-gnu", "t", PPC64LE_POWER10_SAVEGPR_FAR);
    let mut failures = Vec::new();
    for flavor in ["ld", "ld.lld"] {
        let exe = d.join(format!("t-{flavor}"));
        let out = Command::new(driver(d, flavor))
            .env("BALD_CACHE", "0")
            .arg("-static")
            .arg("-o")
            .arg(&exe)
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flavor}: {}", String::from_utf8_lossy(&out.stderr));
        let run = Command::new("qemu-ppc64le-static").args(["-cpu", "power10"]).arg(&exe).output().unwrap();
        if run.status.code() != Some(42) {
            failures.push(format!("{flavor}: {:?} {}", run.status, String::from_utf8_lossy(&run.stderr)));
        }
        std::fs::remove_file(&exe).unwrap();
    }
    assert!(failures.is_empty(), "expected exit 42 (GNU ld 2.42 / LLD 23): {failures:?}");
}
