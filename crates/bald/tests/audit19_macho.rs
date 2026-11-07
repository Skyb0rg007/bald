#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 19): re-run of the round-14..18 Mach-O
//! resolution, dead-strip, incremental and LTO differential fuzzers against
//! the repaired ld64.lld personality, compared with the pinned LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, llvm_tool};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";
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

fn weak_loads(image: &Path, install: &str) -> bool {
    dylib_commands(&std::fs::read(image).unwrap()).iter().any(|c| c.name == install && c.cmd == LC_LOAD_WEAK_DYLIB)
}

/// Severity: wrong-output. Input: compiler-generated (round-19 Mach-O
/// fuzzing, seed 190000; reduced to a compatibility dylib that re-exports
/// `_opt_feature` from `libopt.dylib` through its export list while its own
/// code refers to `opt_feature` through an availability-style
/// `__attribute__((weak_import))` declaration).
///
/// A plain (non-pattern) name in `-exported_symbol` /
/// `-exported_symbols_list` is a strong reference, like `-u`: ld64.lld 23
/// adds it as a strong undefined, so a name the objects reference only
/// weakly becomes a strong import and its library is loaded with
/// `LC_LOAD_DYLIB` (a pattern such as `_opt*` does not strengthen it, and
/// neither does `-reexported_symbols_list`). With `shim.o -lopt
/// -exported_symbol _opt_feature` ld64.lld 23 binds `_opt_feature` strongly
/// and loads `libopt.dylib` normally, native or `-flto`. bald keeps the
/// object's weak import: the bind is `(weak_import)` and `libopt.dylib`
/// becomes `LC_LOAD_WEAK_DYLIB`, on arm64 and x86_64, so the shim loads on a
/// system without libopt and its re-export of `_opt_feature` dangles. The
/// `-u` form of the same rule was repaired
/// (`audit18_macholto::u_option_makes_a_weak_import_from_bitcode_strong`,
/// `audit15_rlto::macho_u_option_makes_a_weak_import_strong`) only for
/// `opts.undefined` in `crates/bald-macho-prepare` (`weak_imports.remove`);
/// the export-list literals that the same function checks
/// ("referenced from -exported_symbol(s_list)") are not applied.
#[test]
fn exported_symbol_literal_makes_a_weak_import_strong() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t, &[("opt", "_opt_feature")]);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let source = "extern int opt_feature __attribute__((weak_import));\n\
                  int shim_has_feature(void) { return &opt_feature ? opt_feature : -1; }\n";
    let list = t.path("exports.txt");
    std::fs::write(&list, "_opt_feature\n_shim_has_feature\n").unwrap();
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        for mode in ["-O1", "-flto"] {
            let tag = format!("{arch}{mode}");
            let obj =
                t.compile(&["clang", "-target", &target], &format!("shim_{arch}{mode}.c"), source, &["-O1", mode]);
            for how in ["single", "list"] {
                let mut args: Vec<&std::ffi::OsStr> = vec![
                    "-dylib".as_ref(),
                    "-install_name".as_ref(),
                    "/usr/lib/libshim.dylib".as_ref(),
                    obj.as_os_str(),
                    "-lopt".as_ref(),
                    "-lSystem".as_ref(),
                ];
                if how == "single" {
                    args.extend(["-exported_symbol", "_opt_feature"].map(std::ffi::OsStr::new));
                    args.extend(["-exported_symbol", "_shim_has_feature"].map(std::ffi::OsStr::new));
                } else {
                    args.extend([std::ffi::OsStr::new("-exported_symbols_list"), list.as_os_str()]);
                }
                let theirs = t.path(&format!("ref_{tag}_{how}.dylib"));
                assert_success(&ld64(&reference, arch, &root, &theirs, &args), "ld64.lld 23");
                let r = binds_of(&theirs, "_opt_feature");
                assert!(
                    !r.is_empty()
                        && r.iter().all(|l| !l.contains("weak"))
                        && !weak_loads(&theirs, "/usr/lib/libopt.dylib"),
                    "{tag} {how}: ld64.lld 23 imports _opt_feature strongly: {r:?}"
                );
                let ours = t.path(&format!("bald_{tag}_{how}.dylib"));
                assert_success(&ld64(&bald_executable(), arch, &root, &ours, &args), "bald");
                let b = binds_of(&ours, "_opt_feature");
                let weak_load = weak_loads(&ours, "/usr/lib/libopt.dylib");
                if b.is_empty() || b.iter().any(|l| l.contains("weak")) || weak_load {
                    failures.push(format!("{tag} {how}: binds {b:?}, LC_LOAD_WEAK_DYLIB {weak_load}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "an export list's plain name _opt_feature is a strong reference (ld64.lld 23), so libopt is a required \
         dependency; bald kept the object's weak import: {failures:?}"
    );
}
