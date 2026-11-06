#![cfg(target_os = "linux")]
//! Round-16 audit: differential fuzzing of PE, Mach-O and Wasm relink-cache
//! and incremental relinks against fresh (`BALD_CACHE=0`) links after random
//! sequences of realistic source edits.
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn clang_macho(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=x86_64-apple-macos11", "-O1", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links a dylib with bald's ld64.lld personality and returns `--stats`.
fn ld64(dir: &Path, cache: &str, out: &Path, extra: &[&str], inputs: &[&Path]) -> String {
    let link = dir.join("ld64.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let output = Command::new(&link)
        .env("BALD_CACHE", cache)
        .args(["--stats", "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"])
        .args(extra)
        .args(inputs)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The `_f` line of the image's export trie, without its address.
fn export_of_f(image: &Path) -> String {
    let output = Command::new("llvm-objdump").args(["--macho", "--exports-trie"]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.split_once("  _f").map(|(_, rest)| format!("_f{rest}")))
        .unwrap_or_default()
}

/// Severity: runtime. Input: compiler-generated.
///
/// `m0.o` calls `f`, which only the archive member `libm.a(m2.o)` defines, so
/// the first link extracts `m2.o`. Then the loose object `m1.o` gains a weak
/// default `__attribute__((weak)) int f(int x) { return x * 5 + 889; }`.
/// ld64 and ld64.lld (LLD 23) search archives only for names still undefined,
/// so a fresh link resolves `f` to `m1.o`'s weak definition, no longer
/// extracts `m2.o`, and exports `_f [weak_def]` (bald with `BALD_CACHE=0`
/// agrees). Bald's Mach-O `--incremental` patch takes the edit (`patch-link`)
/// although `docs/macho-incremental.md` says a changed object's new external
/// names must not be names an unchanged object referenced: the new name is
/// only weak, and the patch keeps `m2.o` in the image and every reference
/// bound to its strong `f`. The relinked dylib exports a plain `_f` whose
/// body is the archive's, so `run()` returns 33 * 79 + 4989 = 7596 instead
/// of 1054 (observed by loading both images and calling `_run`); an
/// executable behaves the same way. A strong new definition correctly
/// declines the patch, and bald's Wasm patch handles the weak case.
/// Found by the round-16 Mach-O relink fuzzer (weak "shadow" edits).
#[test]
fn macho_patch_lets_a_new_weak_definition_preempt_an_archive_member() {
    if !tool_available("clang") || !tool_available("llvm-ar") || !tool_available("llvm-objdump") {
        eprintln!("skipping: needs clang, llvm-ar and llvm-objdump");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let m0 = clang_macho(dir, "m0", "int f(int);\nint run(void) { return f(33); }\n");
    let m1 = clang_macho(dir, "m1", "int unrelated(int x) { return x; }\n");
    let m2 = clang_macho(dir, "m2", "int f(int x) { return x * 79 + 4989; }\n");
    let archive = dir.join("libm.a");
    let ar = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&m2).output().unwrap();
    assert!(ar.status.success());
    let image = dir.join("out.dylib");
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    let inputs = [m0.as_path(), m1.as_path(), archive.as_path()];
    ld64(dir, cache, &image, &["--incremental"], &inputs);
    clang_macho(
        dir,
        "m1",
        "int unrelated(int x) { return x; }\n__attribute__((weak)) int f(int x) { return x * 5 + 889; }\n",
    );
    let stats = ld64(dir, cache, &image, &["--incremental"], &inputs);
    let fresh_dir = dir.join("fresh");
    std::fs::create_dir(&fresh_dir).unwrap();
    let fresh = fresh_dir.join("out.dylib");
    ld64(dir, "0", &fresh, &["--incremental"], &inputs);
    assert_eq!(export_of_f(&fresh), "_f [weak_def]", "fresh link resolves f to the weak loose definition");
    let body = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn", "--disassemble-symbols=_f"])
        .arg(&image)
        .output()
        .unwrap();
    let body = String::from_utf8_lossy(&body.stdout).into_owned();
    assert_eq!(
        export_of_f(&image),
        export_of_f(&fresh),
        "the relinked dylib must export the weak loose f like a fresh link\n{stats}"
    );
    assert!(body.contains("0x379"), "_f must be m1.o's body (x * 5 + 889):\n{body}\n{stats}");
}
