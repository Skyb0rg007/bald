#![cfg(target_os = "linux")]
//! Round-34 audit of the large batched repair commits (3c817515d, 70aa8873a,
//! 5859016e5, 34cff9161, 7a6525f6b and the merge ce9bcb713): neighbouring
//! cases of the repaired rules on other architectures and output kinds.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-batches-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

/// A directory holding bald under the name `ld`, for `gcc -B`.
fn gnu_driver_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn run_ok(command: &mut Command, what: &str) {
    let out = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// Rule: GNU ld implements `-z dynamic-undefined-weak` /
/// `-z nodynamic-undefined-weak` only for x86 and PowerPC emulations; every
/// other target (RISC-V GNU ld 2.44, ARM and s390x 2.42 checked) warns
/// "-z nodynamic-undefined-weak ignored" and keeps the PIE's undefined weak
/// references loader-bound, so a library supplying them at run time
/// (`LD_PRELOAD`) binds them.
///
/// bald: the A34-LOADERSEM-02 repair (and the merge's
/// `bald-elf-common-policy` `targets::symbol_policy` /
/// `dynamic_undefined_weak`) drop the keyword on AArch64 only. On RISC-V
/// (and ARM, s390x) bald applies it: `wf`/`wv` are settled to 0 and left out
/// of `.dynsym`.
///
/// Consequence: `riscv64-linux-gnu-gcc -fpie -pie -Wl,-z,nodynamic-undefined-weak`
/// of `if (wf) wf(); printf("%d", &wv ? wv : -1)` prints `wf 7` with GNU ld
/// 2.44 under `LD_PRELOAD=libp.so` and `nowf -1` with bald.
#[test]
fn gnu_riscv64_ignores_nodynamic_undefined_weak() {
    let sysroot = std::env::var_os("BALD_A34_RISCV_SYSROOT")
        .map_or_else(|| PathBuf::from("/usr/riscv64-linux-gnu"), PathBuf::from);
    if !have("riscv64-linux-gnu-gcc") || !have("qemu-riscv64-static") || !sysroot.exists() {
        eprintln!("skipping: riscv64 cross gcc, qemu-riscv64-static or sysroot missing");
        return;
    }
    let dir = scratch("rvweak");
    let bin = gnu_driver_dir(&dir);
    std::fs::write(
        dir.join("m.c"),
        "#include <stdio.h>\nextern void wf(void) __attribute__((weak));\nextern int wv __attribute__((weak));\n\
         int main(void){ if (wf) wf(); else puts(\"nowf\"); printf(\"%d\\n\", &wv ? wv : -1); return 0; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("p.c"), "#include <stdio.h>\nint wv = 7; void wf(void){ puts(\"wf\"); }\n").unwrap();
    run_ok(
        Command::new("riscv64-linux-gnu-gcc")
            .current_dir(&dir)
            .arg("-B")
            .arg(&bin)
            .args(["-fPIC", "-shared", "p.c", "-o", "libp.so"]),
        "libp.so",
    );
    run_ok(
        Command::new("riscv64-linux-gnu-gcc").current_dir(&dir).arg("-B").arg(&bin).args([
            "-fpie",
            "-pie",
            "-O1",
            "m.c",
            "-Wl,-z,nodynamic-undefined-weak",
            "-o",
            "m.out",
        ]),
        "m.out",
    );
    let out = Command::new("qemu-riscv64-static")
        .arg("-L")
        .arg(&sysroot)
        .args(["-E", &format!("LD_PRELOAD={}", dir.join("libp.so").display())])
        .arg(dir.join("m.out"))
        .output()
        .unwrap();
    assert!(out.status.success(), "qemu-riscv64-static: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout,
        "wf\n7\n",
        "GNU ld 2.44 (riscv64) ignores -z nodynamic-undefined-weak, so the preloaded wf/wv bind; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
