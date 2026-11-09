#![cfg(target_os = "linux")]
//! Round-34 RELOCRUN (round 11, strict criteria): random-but-valid assembly
//! programs per target that exercise rarely emitted relocation types with odd
//! addends, linked by bald in both personalities and by GNU ld 2.44 / LLD 23,
//! and run (natively or under qemu-user) to compare the values the program
//! computes from its relocated words and immediates.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relocrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// `ld` (GNU personality) or `ld.lld` naming bald.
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
        .arg(format!("--triple={triple}"))
        .arg("--filetype=obj")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, personality: &str, args: &[&str], objs: &[&Path], out: &Path) -> Output {
    Command::new(driver(dir, personality))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .args(objs)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

fn assert_linked(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: link failed (status {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
    );
}

/// Severity: crash (linker panic, index out of bounds; category B).
/// Reference: GNU ld 2.44 links a static executable that references an
/// undefined weak symbol with `-s` (`--strip-all`) and the program runs; the
/// weak reference resolves to 0. LLD 23 likewise.
/// Repro: `.weak wu; _start: movabs $wu, %rdi; ...exit(rdi == 0 ? 42 : 1)`,
/// `ld -static -s` (GNU personality): bald panics with "index out of bounds:
/// the len is 0" in `apply_locality`. The same panic hits a GNU-mode ARM
/// static link of any output large enough to need the stub-sizing retry
/// (e.g. 8 MiB of `.text`) with an undefined weak reference, without `-s`:
/// that retry pass assigns addresses with `strip_all` set.
/// Offending function: `crates/bald-layout-assign-records/src/lib.rs`
/// `apply_locality` (the GNU-mode "omit unreferenced undefined weak" loop
/// indexes `records[id.index()]`, but `records` is empty whenever no
/// `.symtab` is emitted). Regression from `3e375755f9`.
#[test]
fn gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("strip-weak");
    let obj = assemble(
        &dir,
        "x86_64-linux-gnu",
        "a",
        "\t.weak wu\n\t.text\n\t.globl _start\n_start:\n\tmovabs $wu, %rdi\n\tmov $1, %eax\n\tmov $42, %ecx\n\
         \ttest %rdi, %rdi\n\tcmovz %ecx, %eax\n\tmov %eax, %edi\n\tmov $60, %eax\n\tsyscall\n\
         \t.data\n\t.quad wu+1\n",
    );
    let exe = dir.join("a.out");
    let out = link(&dir, "ld", &["-static", "-s"], &[&obj], &exe);
    assert_linked(&out, "ld -static -s");
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "weak undefined must resolve to 0");
}
