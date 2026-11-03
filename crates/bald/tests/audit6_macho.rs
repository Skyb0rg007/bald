#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 6): realistic compiler output linked with
//! bald as ld64.lld, where bald differs from the pinned ld64.lld 23 (and
//! Apple's ld64).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::symbol_table;
use bald_test_support_macho::macho::{Md, have_tools};

/// A libSystem stub exporting the few C library names these tests import.
fn write_system_stub(t: &Md) -> PathBuf {
    let dir = t.path("sdk");
    std::fs::create_dir_all(&dir).unwrap();
    let targets = "arm64-macos, x86_64-macos";
    std::fs::write(
        dir.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\n\
             install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
             exports:\n  - targets: [ {targets} ]\n    symbols: [ _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    dir
}

/// Link with bald (`BALD_CACHE=0`) for `arch`, macOS 13, against the stub.
fn link(t: &Md, out: &str, arch: &str, inputs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
    let sdk = write_system_stub(t);
    let path = t.path(out);
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "13.0", "13.0", "-o"])
        .arg(&path)
        .args(inputs)
        .args(extra)
        .arg("-lSystem")
        .arg("-L")
        .arg(&sdk)
        .output()
        .unwrap();
    (path, output)
}

fn target(arch: &str) -> String {
    format!("{arch}-apple-macos13")
}

/// Severity: runtime. Input: compiler-generated.
/// ld64 and ld64.lld 23 resolve the undefined names of the loaded objects
/// against the archives in command-line order (ld64.lld extracts a member as
/// soon as its archive is read and the name is still undefined; ld64 walks
/// the undefined names in the order they appeared and searches the libraries
/// in order). With `main.o libfast.a libdefault.a`, where `main.o` calls
/// `hook` and `other`, `libfast.a(fast.o)` defines a strong `hook` and
/// `libdefault.a(default.o)` a `__attribute__((weak))` default `hook` beside
/// `other`, both load `fast.o` for `hook` and `default.o` for `other`, and
/// the strong `hook` wins. bald's native archive extraction pops pending
/// names last-in first-out (`Order::Stack`), so `other` is handled first,
/// `default.o`'s weak `hook` makes `hook` defined, and `fast.o` is never
/// loaded: the program calls the weak default (exit 42 instead of 43) and
/// exports `_hook` as a weak definition. The same happens with both members
/// in one archive. When the two `hook`s are both strong, ld64 and ld64.lld
/// report a duplicate symbol and bald links silently. arm64 and x86_64; the
/// LTO path (bitcode `main.o`) already resolves in order. Found linking a
/// program against an override library listed before a library that ships
/// weak default hooks. Likely `crates/bald-macho-driver-archive/src/lib.rs`
/// (`extract_ids_lookup`) and `crates/bald-archive-extract/src/lib.rs`
/// (`extract_ids_with_state` uses `Order::Stack`).
#[test]
fn archive_members_are_extracted_in_command_line_order() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let tgt = target(arch);
        let cc =
            |name: &str, src: &str| t.compile(&["clang", "-target", &tgt], &format!("{name}_{arch}.c"), src, &["-O1"]);
        let main = cc("main", "int hook(void), other(void);\nint main(void) { return hook() + other(); }\n");
        let fast = cc("fast", "int fast_marker;\nint hook(void) { return 43; }\n");
        let default =
            cc("default", "__attribute__((weak)) int hook(void) { return 42; }\nint other(void) { return 0; }\n");
        let libfast = t.archive(&format!("libfast_{arch}.a"), &[&fast]);
        let libdefault = t.archive(&format!("libdefault_{arch}.a"), &[&default]);
        let libboth = t.archive(&format!("libboth_{arch}.a"), &[&fast, &default]);
        for (tag, inputs) in [("two", vec![&main, &libfast, &libdefault]), ("one", vec![&main, &libboth])] {
            let inputs: Vec<&Path> = inputs.into_iter().map(PathBuf::as_path).collect();
            let (path, out) = link(&t, &format!("{tag}_{arch}"), arch, &inputs, &[]);
            assert!(out.status.success(), "{arch} {tag}: {}", String::from_utf8_lossy(&out.stderr));
            let names: Vec<_> = symbol_table(&std::fs::read(&path).unwrap()).into_iter().map(|s| s.name).collect();
            assert!(
                names.iter().any(|n| n == "_fast_marker"),
                "{arch} {tag}: `_hook` is undefined when the first archive providing it is searched, so ld64 and \
                 ld64.lld 23 load fast.o (strong `hook`, exit 43); bald loaded only default.o for `_other` and \
                 called its weak default: {names:?}"
            );
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
/// ld64 and ld64.lld 23 dead-strip before identical code folding: a function
/// nothing live references is removed, and only live functions take part in
/// folding. In an executable linked `-dead_strip --icf=all`, two unreferenced
/// global functions whose bodies equal a live one (`unused_a`, `unused_b`
/// and `used`) are therefore gone from the symbol table and the export trie
/// (ld64.lld 23: `<<dead>>` in the `-map`). bald computes folds and liveness
/// independently and then keeps every symbol of an atom folded into a live
/// representative, so `_unused_a` and `_unused_b` survive as exported names
/// at `_used`'s address (arm64 and x86_64; `--icf=safe`, which does not fold
/// them, and plain `-dead_strip` strip them). `dlsym(RTLD_DEFAULT,
/// "unused_a")` from a `-bundle_loader` plugin finds a function the reference
/// linkers removed, and symbolizers may name `used`'s frames `unused_a`.
/// Found comparing `-dead_strip --icf=all` release links of a C program with
/// duplicated helper functions. Likely `crates/bald-macho-prepare/src/atoms.rs`
/// (`rehome_folds` after the joint ICF/liveness pass).
#[test]
fn dead_functions_folded_into_live_ones_are_still_stripped() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let tgt = target(arch);
        let obj = t.compile(
            &["clang", "-target", &tgt],
            &format!("fold_{arch}.c"),
            "int unused_a(int x) { return x * 7 + 3; }\nint unused_b(int x) { return x * 7 + 3; }\n\
             int used(int x) { return x * 7 + 3; }\n\
             int main(int c, char **v) { int (*volatile p)(int) = used; return p(c); }\n",
            &["-O1"],
        );
        let (path, out) = link(&t, &format!("fold_{arch}"), arch, &[&obj], &["-dead_strip", "--icf=all"]);
        assert!(out.status.success(), "{arch}: {}", String::from_utf8_lossy(&out.stderr));
        let names: Vec<_> = symbol_table(&std::fs::read(&path).unwrap()).into_iter().map(|s| s.name).collect();
        assert!(names.iter().any(|n| n == "_used"), "{arch}: {names:?}");
        assert!(
            !names.iter().any(|n| n == "_unused_a" || n == "_unused_b"),
            "{arch}: nothing references _unused_a/_unused_b, so ld64.lld 23 dead-strips them before folding; \
             bald kept them as (exported) aliases of _used: {names:?}"
        );
    }
}
