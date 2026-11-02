#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 4): realistic compiler output linked with
//! bald as ld64.lld, where bald differs from the pinned ld64.lld 23 (and
//! Apple's ld64).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, symbol_table};
use bald_test_support_macho::macho::{Md, have_clangxx, have_tools};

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

/// Severity: rejection. Input: compiler-generated.
/// An archive member is loaded only for a name nothing else defines yet; a
/// definition in an LLVM bitcode (`-flto`) object counts like any other, so
/// when a native member pulled from the archive refers to a function the
/// bitcode defines, ld64 and ld64.lld 23 bind that reference to the bitcode
/// definition and leave another member that also defines it in the archive.
/// bald (arm64 and x86_64) extracts that second member (`-why_load`: "'_helper'
/// caused load of libb.a(h.o)") and then fails with "duplicate symbol:
/// _helper". Found linking Lua 5.4.6 with `-flto` objects plus a native
/// `liblua.a` (`_luaC_newobjdt` pulled `liblua.a(lgc.o)`); the Mach-O
/// neighbour of the repaired PE F1089.
#[test]
fn archive_member_is_not_loaded_for_a_name_bitcode_defines() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let tgt = target(arch);
        let main = t.compile(
            &["clang", "-target", &tgt],
            &format!("main_{arch}.c"),
            "int helper(int x) { return x * 3; }\nint b_func(int);\nint main(void) { return b_func(2); }\n",
            &["-O2", "-flto"],
        );
        let b = t.compile(
            &["clang", "-target", &tgt],
            &format!("b_{arch}.c"),
            "int helper(int x);\nint b_func(int x) { return helper(x) + 1; }\n",
            &["-O2"],
        );
        let h = t.compile(
            &["clang", "-target", &tgt],
            &format!("h_{arch}.c"),
            "int helper(int x) { return x * 5; }\nint other(int x) { return x; }\n",
            &["-O2"],
        );
        let lib = t.archive(&format!("libb_{arch}.a"), &[&b, &h]);
        let (_, out) = link(&t, &format!("lto_{arch}"), arch, &[&main, &lib], &[]);
        assert!(
            out.status.success(),
            "{arch}: bald refused a link ld64.lld 23 accepts (archive member re-defining a bitcode symbol): {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

const N_EXT: u8 = 0x01;
const MH_WEAK_DEFINES: u32 = 0x8000;

/// Severity: wrong-output. Input: compiler-generated.
/// A C++ constructor or destructor defined inline (`linkonce_odr
/// unnamed_addr`) is emitted `.weak_def_can_be_hidden` by native codegen and
/// is `canBeOmittedFromSymbolTable` in bitcode. When every copy may be hidden,
/// ld64 and ld64.lld 23 make the merged definition private (non-external),
/// whatever mix of native and `-flto` objects holds the copies. bald keeps it
/// a *weak external* (exported in the trie, `MH_WEAK_DEFINES` and
/// `MH_BINDS_TO_WEAK` set, the image's own references weak-bound) when the
/// first copy is native and a later one is bitcode, on arm64 and x86_64, in
/// executables and dylibs. Native-only and bitcode-only links are right
/// (F607 fixed the bitcode-only case). Found in a C++ dylib built from a mix
/// of LTO and non-LTO translation units sharing `std::vector<int>`'s
/// destructor (registered with `__cxa_atexit` for a function-local static).
#[test]
fn native_and_bitcode_auto_hidden_copies_stay_hidden() {
    if !have_tools() || !have_clangxx() {
        eprintln!("skipping: clang++/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let header = "extern \"C\" int puts(const char*);\n\
                  struct Logger { const char *tag; Logger(const char *t) : tag(t) {} ~Logger() { puts(tag); } };\n";
    for arch in ["arm64", "x86_64"] {
        let tgt = target(arch);
        let native = t.compile(
            &["clang++", "-target", &tgt],
            &format!("one_{arch}.cpp"),
            &format!("{header}static Logger one(\"one\");\nint use_one() {{ return one.tag[0]; }}\n"),
            &["-O2"],
        );
        let bitcode = t.compile(
            &["clang++", "-target", &tgt],
            &format!("two_{arch}.cpp"),
            &format!("{header}static Logger two(\"two\");\nint use_two() {{ return two.tag[0]; }}\n"),
            &["-O2", "-flto"],
        );
        let lib = format!("liblog_{arch}.dylib");
        let (path, out) =
            link(&t, &lib, arch, &[&native, &bitcode], &["-dylib", "-install_name", "@rpath/liblog.dylib"]);
        assert!(out.status.success(), "{arch}: {}", String::from_utf8_lossy(&out.stderr));
        let image = std::fs::read(path).unwrap();
        let dtor: Vec<_> = symbol_table(&image).into_iter().filter(|s| s.name == "__ZN6LoggerD1Ev").collect();
        assert!(!dtor.is_empty(), "{arch}: no __ZN6LoggerD1Ev in the symbol table");
        assert!(
            dtor.iter().all(|s| s.n_type & N_EXT == 0 && s.n_type & 0x0e == 0x0e),
            "{arch}: every copy of the inline destructor was auto-hidden, so ld64.lld 23 writes it as a \
             non-external definition; bald exports it: {dtor:?}"
        );
        assert_eq!(
            le32(&image, 24) & MH_WEAK_DEFINES,
            0,
            "{arch}: the dylib exports no weak definition, so MH_WEAK_DEFINES must be clear"
        );
    }
}

/// Severity: crash. Input: compiler-generated.
/// Objective-C compiled with ARC and `-flto` (Xcode's "Link-Time
/// Optimization" with ARC on, the default) leaves `llvm.objc.clang.arc.*`
/// markers in the bitcode, which the ObjC ARC contract pass must lower before
/// instruction selection; ld64.lld 23 adds that pass to its LTO code
/// generator (`PreCodeGenPassesHook` -> `createObjCARCContractPass`) and links.
/// bald's LTO backend does not, so its LLVM aborts with "LLVM ERROR: Cannot
/// select: intrinsic %llvm.objc.clang.arc.noop.use" and bald dies with
/// SIGABRT, for full and thin LTO on arm64 and x86_64. Found linking a
/// Foundation command-line tool built with `-fobjc-arc -flto`.
#[test]
fn objc_arc_bitcode_links_with_lto() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let objc = t.path("libobjc.tbd");
    std::fs::write(
        &objc,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
         install-name: '/usr/lib/libobjc.A.dylib'\ncurrent-version: 228\n\
         exports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ _objc_msgSend, _objc_retain, \
         _objc_release, _objc_autorelease, _objc_autoreleaseReturnValue, _objc_retainAutoreleasedReturnValue, \
         _objc_unsafeClaimAutoreleasedReturnValue, _objc_claimAutoreleasedReturnValue, \
         _objc_retainAutoreleaseReturnValue, _objc_storeStrong, _objc_opt_new, _objc_opt_self ]\n    \
         objc-classes: [ NSObject ]\n...\n",
    )
    .unwrap();
    let src = "@interface NSObject\n+ (id)new;\n- (id)self;\n@end\n\
               static id keep;\n\
               id make_one(void) { return [NSObject new]; }\n\
               void store(void) { keep = [make_one() self]; }\n\
               int main(void) { store(); return keep != 0; }\n";
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tgt = target(arch);
            let name = format!("arc_{arch}_{}.m", &lto[6..]);
            let bitcode = t.compile(&["clang", "-target", &tgt], &name, src, &["-fobjc-arc", "-O2", lto]);
            let (_, out) = link(&t, &format!("arc_{arch}_{}", &lto[6..]), arch, &[&bitcode, &objc], &[]);
            assert!(
                out.status.success(),
                "{arch} {lto}: ld64.lld 23 links ARC bitcode; bald failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
