#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str, arg: &str) -> bool {
    Command::new(tool).arg(arg).output().is_ok_and(|o| o.status.success())
}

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

/// The ppc64 `_savegpr0_N`/`_restgpr0_N` routines are
/// provided by the linker and GCC calls them with `R_PPC64_REL24` even from
/// Power10 PC-relative code, which keeps no TOC pointer in r2. GNU ld 2.42
/// (and 2.44) places a copy of the routine in the caller's stub group
/// (`0000021f._savegpr0_23`) when it is out of branch range, and LLD 23
/// places the routines next to the code, so neither depends on r2; both
/// programs run and exit 42 under `qemu-ppc64le -cpu power10`.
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
