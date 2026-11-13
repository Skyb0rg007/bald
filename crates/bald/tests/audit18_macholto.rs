#![cfg(target_os = "linux")]
//! Mach-O LTO audit regressions (round 18): differential fuzzing of the
//! ld64.lld personality against the pinned LLD 23 with `-flto` /
//! `-flto=thin` objects combined with export control (export lists with
//! wildcards, `-exported_symbol`, `-no_exported_symbols`, visibility),
//! dead stripping, Objective-C and C++ bitcode, thread-local variables,
//! weak definitions coalescing with dylibs and the LTO side options.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{dylib_commands, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_clangxx, have_tools, llvm_tool};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";
const N_EXT: u8 = 0x01;
const N_PEXT: u8 = 0x10;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;

/// A stand-in SDK root with libSystem and the text stubs in `stubs`
/// (`(library name, exported symbols)`), installed as `/usr/lib/lib<name>`.
fn sdk(t: &Md, stubs: &[(&str, &str)]) -> PathBuf {
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    let system = [("System", "dyld_stub_binder, __tlv_bootstrap")];
    for (name, symbols) in system.iter().chain(stubs) {
        let install = if *name == "System" {
            "/usr/lib/libSystem.B.dylib".to_owned()
        } else {
            format!("/usr/lib/lib{name}.dylib")
        };
        std::fs::write(
            root.join(format!("usr/lib/lib{name}.tbd")),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

/// Run `linker` as ld64 for `arch` against `root`, writing `out`.
fn ld64(linker: &Path, arch: &str, root: &Path, out: &Path, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(args)
        .output()
        .unwrap()
}

/// The export-trie lines `llvm-objdump --exports-trie` prints for `image`,
/// with the addresses dropped.
fn exports(image: &Path) -> Vec<String> {
    let out = llvm_tool("llvm-objdump").args(["--macho", "--exports-trie"]).arg(image).output().unwrap();
    assert_success(&out, "llvm-objdump --exports-trie");
    let mut lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip_while(|l| !l.starts_with("Exports trie"))
        .skip(1)
        .map(|l| {
            let l = l.trim();
            match l.split_once(char::is_whitespace) {
                Some((address, rest)) if address.starts_with("0x") => rest.trim().to_owned(),
                _ => l.to_owned(),
            }
        })
        .filter(|l| !l.is_empty())
        .collect();
    lines.sort();
    lines
}

/// Severity: wrong-output. Input: compiler-generated (round-18 Mach-O LTO
/// fuzzing; reduced from a dylib built with `-flto` that carries a
/// vendored, `visibility("hidden")` copy of a function another library it
/// links also exports, and that exports its API by an
/// `-exported_symbols_list` wildcard covering both names).
///
/// A wildcard in an export list re-exports a dylib's symbol only when that
/// name is not defined by the image itself: ld64.lld 23 resolves `_codec_crc32`
/// to the image's own hidden definition, so `_codec_c*` matches nothing to
/// export or re-export (bald agrees when the object is native). When the
/// object is bitcode (`-flto=full` or `-flto=thin`), LTO internalizes the
/// hidden definition and bald then matches the pattern against the dylib's
/// `_codec_crc32` and writes a `[re-export] _codec_crc32 (from libcodec)`
/// trie entry, on arm64 and x86_64. Clients of the library then see an
/// export it never meant to provide, bound to another library. Likely
/// `crates/bald-macho-link/src/reexports.rs` (`plan`'s `from_dylib` asks
/// whether the post-LTO `globals` define the name; the internalized hidden
/// definition is no longer there, so the dylib's export looks unclaimed).
#[test]
fn export_pattern_does_not_reexport_a_name_a_hidden_bitcode_definition_owns() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t, &[("codec", "_codec_crc32, _codec_open")]);
    let list = t.path("exports.txt");
    std::fs::write(&list, "_codec_app_*\n_codec_c*\n").unwrap();
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let source = "__attribute__((visibility(\"hidden\"))) unsigned codec_crc32(const unsigned char *p, unsigned long n) {\n\
                  \x20 unsigned c = ~0u;\n\
                  \x20 while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & -(c & 1)); }\n\
                  \x20 return ~c;\n}\n\
                  int codec_open(const char *);\n\
                  int codec_app_check(const char *s, unsigned long n) { return codec_open(s) + (int)codec_crc32((const unsigned char *)s, n); }\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let obj = t.compile(&["clang", "-target", &target], &format!("app_{tag}.c"), source, &["-O2", lto]);
            let args = [
                "-dylib".as_ref(),
                "-install_name".as_ref(),
                "/usr/lib/libapp.dylib".as_ref(),
                obj.as_os_str(),
                "-lcodec".as_ref(),
                "-lSystem".as_ref(),
                "-exported_symbols_list".as_ref(),
                list.as_os_str(),
            ];
            let theirs = t.path(&format!("ref_{tag}.dylib"));
            assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld 23");
            assert_eq!(exports(&theirs), ["_codec_app_check"], "{tag}: ld64.lld 23 exports only the API");
            let ours = t.path(&format!("bald_{tag}.dylib"));
            assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald");
            let got = exports(&ours);
            if got != ["_codec_app_check"] {
                failures.push(format!("{tag}: {got:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "_codec_crc32 is the image's own hidden definition, so the `_codec_c*` pattern must not re-export \
         libcodec's _codec_crc32 (ld64.lld 23, and bald with a native object); bald's export tries: {failures:?}"
    );
}

/// The symbol-table `n_type` of every `name` entry in `image`.
fn symbol_types(image: &Path, name: &str) -> Vec<u8> {
    let data = std::fs::read(image).unwrap();
    symbol_table(&data).into_iter().filter(|s| s.name == name).map(|s| s.n_type).collect()
}

/// Severity: runtime. Input: compiler-generated (round-18 Mach-O LTO
/// fuzzing; reduced to a C++ dylib whose plugin translation units are
/// built with `-fvisibility=hidden`, one of them with `-flto`, while its
/// API unit is built with default visibility, all using a header's
/// `static inline` data member).
///
/// A weak definition is exported when any of its copies is not
/// `private_extern` (ld64; ld64.lld 23 ANDs `privateExtern` across the
/// copies it coalesces). `Registry::count` is a weak private external in the
/// two hidden-visibility units and a weak external in `api.cpp`, so with
/// `plugin_a.o plugin_b.o api.o` ld64.lld 23 exports `__ZN8Registry5countE`
/// `[weak_def]`, as bald does when every object is native. When the middle
/// unit is bitcode (`-flto=full` or `-flto=thin`), bald makes the merged
/// definition non-external ("was a private external") and leaves it out of
/// the export trie, on arm64 and x86_64: the later native default-visibility
/// copy's vote is lost once a bitcode copy took part. Another image's copy
/// of `Registry::count` then no longer coalesces with the dylib's, so the
/// program sees two counters. Distinct from
/// `audit5_macho::bitcode_auto_hidden_copy_does_not_hide_a_native_exported_copy`
/// (auto-hide, now passing) and `audit4_macho::native_and_bitcode_auto_hidden_copies_stay_hidden`.
/// Likely the weak-definition visibility merge around LTO in
/// `crates/bald-macho-driver-lto` / `crates/bald-macho-coalesce`.
#[test]
fn native_default_visibility_copy_keeps_a_weak_definition_exported_after_a_bitcode_hidden_copy() {
    if !have_tools() || !have_clangxx() {
        eprintln!("skipping: clang++/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t, &[]);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let header = "struct Registry { static inline int count = 0; };\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let cxx = ["clang++", "-target", &target];
        let a = t.compile(
            &cxx,
            &format!("plugin_a_{arch}.cpp"),
            &format!("{header}int plugin_a() {{ return ++Registry::count; }}\n"),
            &["-std=c++17", "-O1", "-fvisibility=hidden"],
        );
        let api = t.compile(
            &cxx,
            &format!("api_{arch}.cpp"),
            &format!("{header}int registry_count() {{ return Registry::count; }}\n"),
            &["-std=c++17", "-O1"],
        );
        let strong = t.compile(
            &["clang", "-target", &target],
            &format!("strong_{arch}.s"),
            ".section __DATA,__data\n.globl __ZN8Registry5countE\n.private_extern __ZN8Registry5countE\n\
             .p2align 2\n__ZN8Registry5countE: .long 9\n",
            &[],
        );
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let b = t.compile(
                &cxx,
                &format!("plugin_b_{tag}.cpp"),
                &format!("{header}int plugin_b() {{ return ++Registry::count; }}\n"),
                &["-std=c++17", "-O1", "-fvisibility=hidden", lto],
            );
            let args = [
                "-dylib".as_ref(),
                "-install_name".as_ref(),
                "/usr/lib/libreg.dylib".as_ref(),
                a.as_os_str(),
                b.as_os_str(),
                api.as_os_str(),
                "-lSystem".as_ref(),
            ];
            let theirs = t.path(&format!("ref_{tag}.dylib"));
            assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld 23");
            assert!(
                exports(&theirs).iter().any(|e| e == "__ZN8Registry5countE [weak_def]"),
                "{tag}: ld64.lld 23 exports Registry::count: {:?}",
                exports(&theirs)
            );
            let ours = t.path(&format!("bald_{tag}.dylib"));
            assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald");
            let exported = exports(&ours).iter().any(|e| e == "__ZN8Registry5countE [weak_def]");
            let types = symbol_types(&ours, "__ZN8Registry5countE");
            if !exported || types.iter().any(|ty| ty & N_EXT == 0 || ty & N_PEXT != 0) {
                failures.push(format!("{tag}: exported {exported}, n_type {types:x?}"));
            }
            for (label, objects, visible) in [
                ("hidden_only", vec![&a, &b], false),
                ("ir_only", vec![&b], false),
                ("public_first", vec![&api, &b, &a], true),
                ("strong_hidden", vec![&strong, &a, &b, &api], false),
            ] {
                let mut args = vec!["-dylib".as_ref()];
                args.extend(objects.iter().map(|object| object.as_os_str()));
                args.push("-lSystem".as_ref());
                let theirs = t.path(&format!("ref_{tag}_{label}.dylib"));
                assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld visibility control");
                let ours = t.path(&format!("bald_{tag}_{label}.dylib"));
                assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald visibility control");
                assert_eq!(exports(&ours), exports(&theirs), "{tag}/{label}");
                assert_eq!(
                    exports(&ours).iter().any(|entry| entry == "__ZN8Registry5countE [weak_def]"),
                    visible,
                    "{tag}/{label}: only coalesced weak definitions with a public copy export the counter"
                );
            }
        }
    }
    assert!(
        failures.is_empty(),
        "api.o's copy of Registry::count has default visibility, so the coalesced weak definition stays a \
         weak external in the export trie (ld64.lld 23, and bald with native objects); bald hid it: {failures:?}"
    );
}

/// The dyld-info binding lines (`llvm-objdump --bind` for classic opcodes,
/// `--dyld-info` for chained fixups) that name `symbol` in `image`.
fn binds_of(image: &Path, symbol: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for flags in [&["--macho", "--bind"][..], &["--macho", "--dyld-info"][..]] {
        let out = llvm_tool("llvm-objdump").args(flags).arg(image).output().unwrap();
        if !out.status.success() {
            continue;
        }
        lines.extend(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| l.split_whitespace().any(|w| w == symbol))
                .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")),
        );
    }
    lines
}

/// Severity: runtime. Input: compiler-generated (round-18 Mach-O LTO
/// fuzzing; reduced to an app that weak-links an optional framework,
/// `-weak_framework Haptics`, and stores one of its functions in a hook
/// pointer, built with `-flto`).
///
/// Every symbol imported from a library linked with `-weak_framework` /
/// `-weak_library` / `-weak-l` is a weak import, so dyld binds it to NULL
/// when the library is missing at run time. ld64.lld 23 writes the data
/// pointer's bind `(weak_import)` (classic opcodes) / `(weak import)`
/// (chained fixups) whether `main.o` is native or bitcode, and bald does for
/// a native object. For a `-flto=full` or `-flto=thin` object bald writes an
/// ordinary strong bind, on arm64 and x86_64 and in both fixup formats, so on
/// a system without the framework dyld refuses to launch the program
/// ("Symbol not found") instead of leaving the hook NULL. Also seen for
/// thread-local variables imported from a `-weak_library` dylib. Likely the
/// weak-library import flag is applied to the input objects' undefined
/// symbols before LTO and not to the LTO-generated object's
/// (`crates/bald-macho-driver-lto` / `crates/bald-macho-link`).
#[test]
fn lto_references_to_a_weak_framework_are_weak_imports() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t, &[]);
    let framework = root.join("System/Library/Frameworks/Haptics.framework");
    std::fs::create_dir_all(&framework).unwrap();
    std::fs::write(
        framework.join("Haptics.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\n\
             install-name: '/System/Library/Frameworks/Haptics.framework/Versions/A/Haptics'\n\
             current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ _haptics_play ]\n...\n"
        ),
    )
    .unwrap();
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let source = "void haptics_play(int);\nvoid (*volatile feedback_hook)(int) = haptics_play;\n\
                  int main(void) { if (feedback_hook) feedback_hook(3); return 0; }\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let obj = t.compile(&["clang", "-target", &target], &format!("app_{tag}.c"), source, &["-O1", lto]);
            for fixups in ["-no_fixup_chains", "-fixup_chains"] {
                let args = [
                    obj.as_os_str(),
                    "-lSystem".as_ref(),
                    "-weak_framework".as_ref(),
                    "Haptics".as_ref(),
                    fixups.as_ref(),
                ];
                let theirs = t.path(&format!("ref_{tag}{fixups}"));
                assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld 23");
                let r = binds_of(&theirs, "_haptics_play");
                assert!(
                    !r.is_empty() && r.iter().all(|l| l.contains("weak_import") || l.contains("weak import")),
                    "{tag} {fixups}: ld64.lld 23 weak-imports _haptics_play: {r:?}"
                );
                let ours = t.path(&format!("bald_{tag}{fixups}"));
                assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald");
                let b = binds_of(&ours, "_haptics_play");
                if b.is_empty() || !b.iter().all(|l| l.contains("weak_import") || l.contains("weak import")) {
                    failures.push(format!("{tag} {fixups}: {b:?}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "symbols from a -weak_framework library are weak imports (ld64.lld 23, and bald for a native object); \
         bald bound _haptics_play strongly from the LTO object: {failures:?}"
    );
}

/// Severity: runtime. Input: compiler-generated (round-18 Mach-O LTO
/// fuzzing; an optional entry point declared `__attribute__((weak_import))`
/// in availability-guarded code, required with `-u`, in a `-flto` build).
///
/// A `-u` name is a strong reference, so a symbol only weakly referenced by
/// the objects becomes a strong import from a library loaded with
/// `LC_LOAD_DYLIB` (ld64.lld 23; for native objects this is
/// `audit15_rlto::macho_u_option_makes_a_weak_import_strong`, which bald now
/// passes). With `main.o -lopt -u _opt_feature`, where `main.o` refers to
/// `opt_feature` only through a `weak_import` declaration, ld64.lld 23 binds
/// `_opt_feature` strongly whether `main.o` is native or bitcode. For a
/// `-flto=full` or `-flto=thin` `main.o` bald writes the bind
/// `(weak_import)` and loads `libopt.dylib` with `LC_LOAD_WEAK_DYLIB`, on
/// arm64 and x86_64, so dyld starts the program without the library `-u`
/// made mandatory. The repair applies `-u` to the input objects' weak
/// references but not to those of the LTO-generated object (possibly the
/// same post-LTO import-flag path as
/// `lto_references_to_a_weak_framework_are_weak_imports`, but the opposite
/// rule). Likely `crates/bald-macho-driver-lto` / `crates/bald-macho-symbol-plan`.
#[test]
fn u_option_makes_a_weak_import_from_bitcode_strong() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t, &[("opt", "_opt_feature")]);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let source = "extern int opt_feature __attribute__((weak_import));\nint *volatile feat = &opt_feature;\n\
                  int main(void) { return feat ? *feat : 0; }\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let obj = t.compile(&["clang", "-target", &target], &format!("main_{tag}.c"), source, &["-O1", lto]);
            let args = [obj.as_os_str(), "-lopt".as_ref(), "-lSystem".as_ref(), "-u".as_ref(), "_opt_feature".as_ref()];
            let theirs = t.path(&format!("ref_{tag}"));
            assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld 23");
            let r = binds_of(&theirs, "_opt_feature");
            assert!(
                !r.is_empty() && r.iter().all(|l| !l.contains("weak")),
                "{tag}: ld64.lld 23 imports _opt_feature strongly: {r:?}"
            );
            let ours = t.path(&format!("bald_{tag}"));
            assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald");
            let b = binds_of(&ours, "_opt_feature");
            let weak_load = dylib_commands(&std::fs::read(&ours).unwrap())
                .iter()
                .any(|c| c.name == "/usr/lib/libopt.dylib" && c.cmd == LC_LOAD_WEAK_DYLIB);
            if b.is_empty() || b.iter().any(|l| l.contains("weak")) || weak_load {
                failures.push(format!("{tag}: binds {b:?}, LC_LOAD_WEAK_DYLIB {weak_load}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "-u _opt_feature makes the reference strong (ld64.lld 23, and bald for a native object); bald kept the \
         LTO object's weak import: {failures:?}"
    );
}
