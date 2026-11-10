#![cfg(target_os = "linux")]
//! Round-34 audit (FARRUN, round 12 strict criteria): programs whose code is
//! far apart so the linker must insert range-extension thunks, linked by bald
//! and run under qemu-user.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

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

const BTI_NOTE: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.word 4, 16, 5\n.asciz \"GNU\"\n\
                        .word 0xc0000000, 4, 1, 0\n";

/// Severity: crash (debug-build arithmetic overflow panic), category B.
///
/// Reference: GNU ld 2.44 and LLD 23 link this BTI program (a call from
/// code 132 MiB past `.plt` to a shared library function, so it needs a
/// range-extension veneer to the PLT entry, with `-z force-bti`); the result
/// runs and exits 42 under `qemu-aarch64 -cpu max`.
///
/// Repro: `lib.so` = `ext: bti c; mov x0,#42; ret` plus a BTI property note,
/// linked `-shared`. Main: `_start: bti c; bl farfn; exit(x0)`, a 132 MiB
/// NOBITS `.text.pad`, then `farfn: b ext`, plus the BTI note; linked
/// `main.o lib.so -z force-bti`. Both bald personalities panic with
/// "attempt to subtract with overflow" at `crates/bald-veneer-pads/src/lib.rs`
/// `Pads::plan`: for a veneer target in `.plt` (no input sections), the
/// partition point lands on the last input section of another output section,
/// and `target - start` is computed before the `o == output` check that would
/// reject it. Suggested fix: return `Ok(None)` when `o != output` before
/// computing `target - start`.
#[test]
fn aarch64_bti_veneer_to_a_far_plt_entry_links_and_runs() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let triple = "aarch64-linux-gnu";
    let note = assemble(d, triple, "note", BTI_NOTE);
    let lib = assemble(d, triple, "lib", ".text\n.globl ext\n.type ext,%function\next:\n bti c\n mov x0, #42\n ret\n");
    let main = assemble(
        d,
        triple,
        "main",
        ".text\n.globl _start\n.type _start,%function\n_start:\n bti c\n bl farfn\n mov x8, #93\n svc #0\n\
         .section .text.pad,\"ax\",@nobits\n.space 0x8400000\n\
         .section .text.far,\"ax\",@progbits\n.type farfn,%function\nfarfn:\n b ext\n",
    );
    for flavor in ["ld", "ld.lld"] {
        let so = d.join("libext.so");
        let out = Command::new(driver(d, flavor))
            .env("BALD_CACHE", "0")
            .args(["-shared", "-soname", "libext.so"])
            .arg(&lib)
            .arg(&note)
            .arg("-o")
            .arg(&so)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flavor} -shared: {}", String::from_utf8_lossy(&out.stderr));
        let exe = d.join("a.out");
        let out = Command::new(driver(d, flavor))
            .env("BALD_CACHE", "0")
            .args(["-z", "force-bti", "-dynamic-linker", "/lib/ld-linux-aarch64.so.1"])
            .arg(&main)
            .arg(&note)
            .arg(&so)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flavor}: link failed: {}", String::from_utf8_lossy(&out.stderr));
        let sysroot = std::env::var_os("BALD_TEST_AARCH64_SYSROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| bald_test_support_base::cross::sysroot_path("/usr/aarch64-linux-gnu"));
        if have("qemu-aarch64-static") && sysroot.join("lib/ld-linux-aarch64.so.1").exists() {
            let run = Command::new("qemu-aarch64-static")
                .args(["-cpu", "max", "-L"])
                .arg(&sysroot)
                .arg("-E")
                .arg(format!("LD_LIBRARY_PATH={}", d.display()))
                .arg(&exe)
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(42), "{flavor}: {}", String::from_utf8_lossy(&run.stderr));
        }
        std::fs::remove_file(&exe).unwrap();
    }
}

/// Severity: crash (index out of bounds, also in release builds), category B.
///
/// Reference: LLD 23 (and GNU ld 2.44) link this static program and it runs,
/// exiting 42 under qemu-aarch64.
///
/// Repro: AArch64 `_start` calls `farfn` placed behind a 132 MiB NOBITS
/// `.text.pad` (so a range-extension veneer is needed) and takes
/// `__init_array_end - __init_array_start` (one 8-byte `.init_array` entry);
/// `ld.lld -static -e _start`. bald's ld.lld personality panics with "index
/// out of bounds: the len is 0 but the index is 1" at
/// `crates/bald-layout-symbol-range/src/lib.rs` `lld_end_section`, called
/// from `bald-layout-assign-values` `script_symbol_shndx` with an empty
/// `prep.sec_shndx` (the symbol-less sizing pass a large output with veneers
/// goes through; the other uses of `sec_shndx` there use `.get()`). Found
/// as a crash linking a static glibc C++ program (crt1 references
/// `__init_array_end`) with far code. GNU mode and `-s` are not affected.
#[test]
fn lld_static_far_call_with_init_array_end_links_and_runs() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let obj = assemble(
        d,
        "aarch64-linux-gnu",
        "a",
        ".text\n.globl _start\n.type _start,%function\n_start:\n bl farfn\n\
         adrp x1, __init_array_end\n add x1, x1, :lo12:__init_array_end\n\
         adrp x2, __init_array_start\n add x2, x2, :lo12:__init_array_start\n\
         sub x1, x1, x2\n add x0, x0, x1\n mov x8, #93\n svc #0\n\
         .section .init_array,\"aw\",@init_array\n.p2align 3\n.quad 0\n\
         .section .text.pad,\"ax\",@nobits\n.space 0x8400000\n\
         .section .text.far,\"ax\",@progbits\n.type farfn,%function\nfarfn:\n mov x0, #34\n ret\n",
    );
    let exe = d.join("a.out");
    let out = Command::new(driver(d, "ld.lld"))
        .env("BALD_CACHE", "0")
        .args(["-static", "-e", "_start"])
        .arg(&obj)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(out.status.success(), "link failed: {}", String::from_utf8_lossy(&out.stderr));
    if have("qemu-aarch64-static") {
        let run = Command::new("qemu-aarch64-static").arg(&exe).output().unwrap();
        assert_eq!(run.status.code(), Some(42), "{}", String::from_utf8_lossy(&run.stderr));
    }
    std::fs::remove_file(&exe).unwrap();
}
