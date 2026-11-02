#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 5): realistic compiler output linked with
//! bald as ld64.lld, where bald differs from the pinned ld64.lld 23 (and
//! Apple's ld64).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, symbol_table};
use bald_test_support_macho::macho::{Md, exports_text, have_clangxx, have_tools};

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
             exports:\n  - targets: [ {targets} ]\n    symbols: [ _puts, ___cxa_atexit, dyld_stub_binder ]\n...\n"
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
        .args(["-arch", arch, "-platform_version", "macos", "13", "13", "-o"])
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

const N_EXT: u8 = 0x01;
const MH_WEAK_DEFINES: u32 = 0x8000;

/// Severity: wrong-output. Input: compiler-generated.
/// A weak definition may be hidden only when *every* copy is
/// `.weak_def_can_be_hidden` (ld64; ld64.lld 23 ANDs `weakDefCanBeHidden`
/// across copies). An inline function whose address one translation unit
/// takes is a plain weak external there (it is not `unnamed_addr`), so the
/// merged definition stays a weak external exported from the dylib, which is
/// what ld64.lld 23 writes and what bald writes for native-only links and
/// when the native copy comes first. When an `-flto` (full or thin) object
/// with an auto-hideable copy comes *before* the native non-hideable copy,
/// bald makes `__Z3inli` a non-external symbol: missing from the export trie
/// and `MH_WEAK_DEFINES` clear, on arm64 and x86_64. The native copy's vote
/// is lost when it is turned into a reference to the IR winner, and the
/// round-4 auto-hide repair then consults only the bitcode copies. Another
/// image's copy of the inline function no longer coalesces with this one, so
/// `&inl` differs between images (C++ requires one address). Found in a C++
/// dylib mixing LTO and non-LTO translation units where one non-LTO unit
/// registers a header inline function as a callback.
#[test]
fn bitcode_auto_hidden_copy_does_not_hide_a_native_exported_copy() {
    if !have_tools() || !have_clangxx() {
        eprintln!("skipping: clang++/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let header = "__attribute__((noinline)) inline int inl(int x) { return x * 13 + 1; }\n";
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tgt = target(arch);
            let tag = format!("{arch}_{}", &lto[6..]);
            let bitcode = t.compile(
                &["clang++", "-target", &tgt],
                &format!("use_{tag}.cpp"),
                &format!("{header}int use_a(int x) {{ return inl(x); }}\n"),
                &["-O1", lto],
            );
            let native = t.compile(
                &["clang++", "-target", &tgt],
                &format!("addr_{tag}.cpp"),
                &format!("{header}int (*addr_b())(int) {{ return &inl; }}\n"),
                &["-O1"],
            );
            let (path, out) = link(
                &t,
                &format!("libinl_{tag}.dylib"),
                arch,
                &[&bitcode, &native],
                &["-dylib", "-install_name", "@rpath/libinl.dylib"],
            );
            assert!(out.status.success(), "{tag}: {}", String::from_utf8_lossy(&out.stderr));
            let image = std::fs::read(&path).unwrap();
            let inl: Vec<_> = symbol_table(&image).into_iter().filter(|s| s.name == "__Z3inli").collect();
            assert!(!inl.is_empty(), "{tag}: no __Z3inli in the symbol table");
            assert!(
                inl.iter().all(|s| s.n_type & N_EXT != 0),
                "{tag}: the native copy of inl() is not .weak_def_can_be_hidden, so ld64.lld 23 keeps it a \
                 weak external; bald made it non-external: {inl:?}"
            );
            assert!(
                exports_text(&path).contains("__Z3inli"),
                "{tag}: ld64.lld 23 exports __Z3inli; bald's export trie lacks it:\n{}",
                exports_text(&path)
            );
            assert_ne!(
                le32(&image, 24) & MH_WEAK_DEFINES,
                0,
                "{tag}: the dylib exports a weak definition, so MH_WEAK_DEFINES must be set"
            );
        }
    }
}

/// Severity: rejection. Input: compiler-generated.
/// ld64 and ld64.lld 23 resolve an undefined name from the archives in
/// command-line order and load an archive member only for a name nothing
/// loaded defines yet, whether the member is native or LLVM bitcode. With
/// `main.o libfoo.a libbar.a`, where native `libfoo.a(fcompat.o)` and
/// `-flto` `libbar.a(bcompat.o)` both define `compat_hash` (two libraries
/// each bundling a copy of a helper), `libfoo.a(fcompat.o)` provides it and
/// `bcompat.o` stays out. bald selects the bitcode member regardless of the
/// earlier native provider: when `fcompat.o` is loaded anyway (for
/// `foo_extra`) the link fails with "duplicate symbol: _compat_hash", and
/// otherwise the program silently calls `libbar`'s copy instead of
/// `libfoo`'s (a different function at run time). arm64 and x86_64, full
/// and thin LTO. The mirror case (a native member re-defining a bitcode
/// name) was round 4's repair; this is bitcode archive selection ignoring
/// archive order. A dylib listed before the archive is ignored the same way
/// (ld64.lld imports `_compat_hash` from it; bald links the bitcode copy).
/// Found linking an application against a prebuilt native static library
/// and an LTO-built one that both vendor the same hash helper.
#[test]
fn bitcode_archive_member_is_not_loaded_for_a_name_an_earlier_archive_provides() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tgt = target(arch);
            let tag = format!("{arch}_{}", &lto[6..]);
            let cc = |name: &str, src: &str, flags: &[&str]| {
                t.compile(&["clang", "-target", &tgt], &format!("{name}_{tag}.c"), src, flags)
            };
            let main_extra = cc(
                "main_extra",
                "int foo_api(int), bar_api(int), foo_extra(int);\n\
                 int main(void) { return foo_api(1) + bar_api(2) + foo_extra(3); }\n",
                &["-O2"],
            );
            let main = cc(
                "main",
                "int foo_api(int), bar_api(int);\nint main(void) { return foo_api(1) + bar_api(2); }\n",
                &["-O2"],
            );
            let foo = cc("foo", "int compat_hash(int);\nint foo_api(int x) { return compat_hash(x) + 1; }\n", &["-O2"]);
            let fcompat = cc(
                "fcompat",
                "int compat_hash(int x) { return x * 31; }\nint foo_extra(int x) { return x; }\n",
                &["-O2"],
            );
            let bar =
                cc("bar", "int compat_hash(int);\nint bar_api(int x) { return compat_hash(x) + 2; }\n", &["-O2", lto]);
            let bcompat = cc(
                "bcompat",
                "int compat_hash(int x) { return x * 37; }\nint bar_extra(int x) { return -x; }\n",
                &["-O2", lto],
            );
            let libfoo = t.archive(&format!("libfoo_{tag}.a"), &[&foo, &fcompat]);
            let libbar = t.archive(&format!("libbar_{tag}.a"), &[&bar, &bcompat]);

            let (_, out) = link(&t, &format!("extra_{tag}"), arch, &[&main_extra, &libfoo, &libbar], &[]);
            assert!(
                out.status.success(),
                "{tag}: ld64.lld 23 links (libfoo.a(fcompat.o) provides _compat_hash, libbar.a(bcompat.o) stays \
                 out); bald loaded the bitcode member too: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            let (path, out) = link(&t, &format!("plain_{tag}"), arch, &[&main, &libfoo, &libbar], &[]);
            assert!(out.status.success(), "{tag}: {}", String::from_utf8_lossy(&out.stderr));
            let names: Vec<_> = symbol_table(&std::fs::read(&path).unwrap()).into_iter().map(|s| s.name).collect();
            assert!(
                names.iter().any(|n| n == "_foo_extra") && !names.iter().any(|n| n == "_bar_extra"),
                "{tag}: _compat_hash must come from libfoo.a(fcompat.o), the first archive defining it, as in \
                 ld64.lld 23; bald took libbar.a(bcompat.o): {names:?}"
            );

            // A dylib before the archive provides the name the same way.
            let dylib = t.path(&format!("libfoo_{tag}.tbd"));
            std::fs::write(
                &dylib,
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
                 install-name: '/usr/local/lib/libfoo.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    \
                 symbols: [ _foo_api, _compat_hash ]\n...\n",
            )
            .unwrap();
            let (path, out) = link(&t, &format!("dylib_{tag}"), arch, &[&main, &dylib, &libbar], &[]);
            assert!(out.status.success(), "{tag}: {}", String::from_utf8_lossy(&out.stderr));
            let undefined: Vec<_> = symbol_table(&std::fs::read(&path).unwrap())
                .into_iter()
                .filter(|s| s.n_type & 0x0e == 0 && s.n_type & N_EXT != 0)
                .map(|s| s.name)
                .collect();
            assert!(
                undefined.iter().any(|n| n == "_compat_hash"),
                "{tag}: libfoo.dylib, before libbar.a, defines _compat_hash, so ld64.lld 23 imports it and leaves \
                 libbar.a(bcompat.o) out; bald linked the bitcode member's copy (imports: {undefined:?})"
            );
        }
    }
}
