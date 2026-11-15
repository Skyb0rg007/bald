#![cfg(target_os = "linux")]
//! Mach-O Objective-C audit regressions (round 32): clang-compiled
//! Objective-C linked with bald as ld64.lld, checked against the pinned
//! ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

/// A stand-in SDK: libSystem and a libobjc stub, enough for a root class.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    let stub = |file: &str, install: &str, symbols: &str| {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    };
    stub("libSystem.tbd", "/usr/lib/libSystem.B.dylib", "_printf, _puts, dyld_stub_binder");
    stub("libobjc.tbd", "/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache");
    root
}

fn link(program: &Path, bald: bool, args: &[&str], out: &Path, inputs: &[&Path]) -> Output {
    let mut command = Command::new(program);
    if bald {
        command.env("BALD_CACHE", "0");
    }
    command.args(args).arg("-o").arg(out).args(inputs).output().unwrap()
}

/// Names of the functions `__mod_init_func` lists, in the order dyld runs
/// them (the image is linked without chained fixups, so each slot holds
/// the function's address).
fn initializer_order(image: &Path) -> Vec<String> {
    let dump =
        Command::new("llvm-objdump").args(["--macho", "-s", "-j", "__mod_init_func"]).arg(image).output().unwrap();
    assert_success(&dump, "llvm-objdump -s");
    let mut bytes = Vec::new();
    for line in String::from_utf8_lossy(&dump.stdout).lines() {
        let line = line.trim_start();
        let mut words = line.split_whitespace();
        let Some(address) = words.next() else { continue };
        if address.len() < 8 || !address.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        for word in words.take(4) {
            if word.len() != 8 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            for i in 0..4 {
                bytes.push(u8::from_str_radix(&word[i * 2..i * 2 + 2], 16).unwrap());
            }
        }
    }
    let nm = Command::new("llvm-nm").arg(image).output().unwrap();
    assert_success(&nm, "llvm-nm");
    let symbols: Vec<(u64, String)> = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            fields.next()?;
            Some((value, fields.next()?.to_string()))
        })
        .collect();
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&slot| {
            let address = u64::from_le_bytes(slot);
            symbols
                .iter()
                .find(|(value, _)| *value == address)
                .map_or_else(|| format!("{address:#x}"), |(_, name)| name.clone())
        })
        .collect()
}

/// Severity: runtime. Input: compiler-generated.
///
/// With `-ObjC`, ld64.lld 23 loads an archive's members in two passes: it
/// first fetches every member the archive symbol table lists as defining an
/// `_OBJC_CLASS_$_` symbol (in symbol-table order), and only then scans the
/// members for `__objc_catlist`/`__swift*` sections, fetching category-only
/// members (lld `Driver.cpp`, `addFile` for `-ObjC`). So a class member
/// comes before a category member that precedes it in the archive. bald
/// loads all `-ObjC` members in one pass in member order
/// (`has_objc_definitions` in `crates/bald-macho-driver-archive`; for
/// bitcode members, the `-ObjC` selection in `crates/bald-macho-driver-lto`),
/// on arm64 and x86_64 and with native, full-LTO and ThinLTO members, so the
/// category member's input sections come first. The
/// order is observable: dyld runs `__mod_init_func` initializers in image
/// order, so a static library whose category file and class file both have
/// constructors (C `constructor` functions, or C++ globals in Objective-C++
/// files) runs them in the opposite order to ld64.lld; the same input order
/// decides which of two weak definitions the image keeps. `-ObjC` is the
/// default for Xcode/CocoaPods apps linking static libraries.
#[test]
fn objc_flag_loads_class_members_before_category_members() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let root = root.to_str().unwrap();
    let mut failures = Vec::new();
    for (arch, lto) in [("arm64", ""), ("x86_64", ""), ("arm64", "-flto=full"), ("arm64", "-flto=thin")] {
        let target = format!("{arch}-apple-macos11");
        let tag = format!("{arch}{lto}");
        let compile = |name: &str, src: &str| {
            let flags: &[&str] = if lto.is_empty() { &[] } else { &[lto] };
            t.compile(
                &["clang", "-target", &target, "-fobjc-runtime=macosx", "-O1"],
                &format!("{name}_{tag}.m"),
                src,
                flags,
            )
        };
        let category = compile(
            "category",
            "int printf(const char *, ...);\n\
             __attribute__((objc_root_class)) @interface Base { id isa; } @end\n\
             @interface Base (Logging) - (void)log; @end\n\
             @implementation Base (Logging) - (void)log { printf(\"log\\n\"); } @end\n\
             __attribute__((constructor)) static void init_category(void) { printf(\"category\\n\"); }\n",
        );
        let class = compile(
            "class",
            "int printf(const char *, ...);\n\
             __attribute__((objc_root_class)) @interface Base { id isa; } @end\n\
             @implementation Base @end\n\
             __attribute__((constructor)) static void init_class(void) { printf(\"class\\n\"); }\n",
        );
        let main =
            t.compile(&["clang", "-target", &target], &format!("main_{tag}.c"), "int main(void) { return 0; }\n", &[]);
        let archive = t.path(&format!("libkit_{tag}.a"));
        let ar = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&category).arg(&class).output().unwrap();
        assert_success(&ar, "llvm-ar");
        let args = [
            "-arch",
            arch,
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-syslibroot",
            root,
            "-lSystem",
            "-lobjc",
            "-no_fixup_chains",
            "-ObjC",
        ];
        let mut orders = Vec::new();
        for (program, bald) in [(reference_lld_path(Flavor::Ld64Lld), false), (bald_executable(), true)] {
            let out = t.path(&format!("{tag}_{}", if bald { "bald" } else { "lld" }));
            let linked = link(&program, bald, &args, &out, &[&main, &archive]);
            assert_success(&linked, &format!("{} {tag}", program.display()));
            orders.push(initializer_order(&out));
        }
        let expected = ["_init_class", "_init_category"];
        assert_eq!(orders[0], expected, "{tag}: ld64.lld initializer order changed");
        if orders[1] != expected {
            failures.push(format!("{tag}: bald runs initializers {:?}, ld64.lld {:?}", orders[1], orders[0]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
