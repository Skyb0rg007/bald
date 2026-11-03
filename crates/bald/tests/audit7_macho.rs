#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 7): realistic compiler output linked with
//! bald as ld64.lld, where bald differs from the pinned ld64.lld 23 (and
//! Apple's ld64).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::symbol_table;
use bald_test_support_macho::macho::{Md, have_tools};

const TARGETS: &str = "arm64-macos, x86_64-macos";

/// A text stub named `file` with `install` as its install name, exporting `symbols`.
fn write_stub(dir: &Path, file: &str, install: &str, symbols: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(file);
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {TARGETS} ]\ninstall-name: '{install}'\n\
             current-version: 1\nexports:\n  - targets: [ {TARGETS} ]\n    symbols: [ {symbols} ]\n...\n"
        ),
    )
    .unwrap();
    path
}

/// Link with bald (`BALD_CACHE=0`) for `arch`, macOS 13, against a libSystem stub.
fn link(t: &Md, out: &str, arch: &str, inputs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
    let sdk = t.path("sdk");
    write_stub(&sdk, "libSystem.tbd", "/usr/lib/libSystem.B.dylib", "_puts, dyld_stub_binder");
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

/// Names the image's symbol table defines (any section symbol).
fn defined_names(path: &Path) -> Vec<String> {
    symbol_table(&std::fs::read(path).unwrap())
        .into_iter()
        .filter(|s| s.n_type & 0x0e == 0x0e)
        .map(|s| s.name)
        .collect()
}

/// A clang module `Foo` whose map says `link "foo"`, so an object that
/// imports it carries an `LC_LINKER_OPTION` `-lfoo`.
fn write_autolinking_module(t: &Md) -> PathBuf {
    let inc = t.path("inc");
    std::fs::create_dir_all(&inc).unwrap();
    std::fs::write(inc.join("foo.h"), "int f(void);\n").unwrap();
    std::fs::write(inc.join("module.modulemap"), "module Foo {\n  header \"foo.h\"\n  link \"foo\"\n  export *\n}\n")
        .unwrap();
    inc
}

/// Compile `src` (which includes `<foo.h>`) with clang modules, auto-linking `-lfoo`.
fn compile_with_module(t: &Md, arch: &str, name: &str, src: &str) -> PathBuf {
    let inc = write_autolinking_module(t);
    let cache = t.path(&format!("mcache_{arch}"));
    let modules = [
        "-fmodules".to_string(),
        format!("-fmodules-cache-path={}", cache.display()),
        format!("-I{}", inc.display()),
        "-O1".to_string(),
    ];
    let flags: Vec<&str> = modules.iter().map(String::as_str).collect();
    t.compile(&["clang", "-target", &target(arch)], name, src, &flags)
}

/// Severity: runtime. Input: compiler-generated.
/// ld64 and ld64.lld 23 search auto-linked libraries (`LC_LINKER_OPTION`,
/// here from a clang module map's `link "foo"`) only after every
/// command-line input, and only for names still undefined then (ld64.lld's
/// `resolveLCLinkerOptions`; ld64 adds them to the search list last). When a
/// dylib on the command line exports `f`, a call to `f` from an object that
/// auto-links a static `libfoo.a` that also defines `f` binds to the dylib,
/// and `libfoo.a(foo.o)` is never loaded. bald extracts `foo.o` anyway and
/// calls its static copy (`_foo_marker` and a defined `_f` appear in the
/// image) while still writing the dylib's load command, whether the dylib
/// comes before or after the object, on arm64 and x86_64. A command-line
/// archive defining `f` is handled correctly (it wins over the auto-linked
/// one). Found linking a program whose module map auto-links a vendored
/// static library from a `-L` directory while the command line names the
/// shared build of the same library. Likely
/// `crates/bald-macho-driver-load/src/lib.rs` (`add_autolinked_libraries`
/// loads archives as ordinary inputs, ahead of the dylib precedence check).
#[test]
fn auto_linked_archive_does_not_override_a_command_line_dylib() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let libs = t.path("libs");
    let bar = write_stub(&libs, "libbar.tbd", "/usr/lib/libbar.dylib", "_f");
    for arch in ["arm64", "x86_64"] {
        let main = compile_with_module(
            &t,
            arch,
            &format!("main_{arch}.c"),
            "#include <foo.h>\nint main(void) { return f(); }\n",
        );
        let foo = t.compile(
            &["clang", "-target", &target(arch)],
            &format!("foo_{arch}.c"),
            "int foo_marker = 1;\nint f(void) { return 2; }\n",
            &["-O1"],
        );
        let archdir = t.path(&format!("a_{arch}"));
        std::fs::create_dir_all(&archdir).unwrap();
        t.archive(&format!("a_{arch}/libfoo.a"), &[&foo]);
        let dir = format!("-L{}", archdir.display());
        for (tag, inputs) in [("after", [&main, &bar]), ("before", [&bar, &main])] {
            let inputs: Vec<&Path> = inputs.into_iter().map(PathBuf::as_path).collect();
            let (path, out) = link(&t, &format!("{tag}_{arch}"), arch, &inputs, &[&dir]);
            assert!(out.status.success(), "{arch} {tag}: {}", String::from_utf8_lossy(&out.stderr));
            let names = defined_names(&path);
            assert!(
                !names.iter().any(|n| n == "_foo_marker" || n == "_f"),
                "{arch} {tag}: `_f` is exported by the command-line libbar.dylib, so ld64 and ld64.lld 23 bind \
                 the call to it and never load the auto-linked libfoo.a(foo.o); bald loaded foo.o and calls its \
                 static `_f`: defined {names:?}"
            );
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
/// `-ObjC` loads every Objective-C member of the archives the command line
/// names. It does not apply to auto-linked (`LC_LINKER_OPTION`) archives:
/// ld64 never calls `forEachAtom` on an archive it found through a linker
/// option unless `-force_load_swift_libs` asks for it, and ld64.lld 23 loads
/// them without `-ObjC`'s member scan; both leave an auto-linked archive's
/// unreferenced Objective-C members out (as both, and bald, do for
/// `-all_load`). bald passes `-ObjC` to the auto-linked archive, so an
/// unreferenced class (`_OBJC_CLASS_$_Cat`) and everything else in its member
/// (`_unrelated_c`) are linked and registered with the runtime, on arm64 and
/// x86_64. Found linking an app with Xcode's usual `-ObjC` whose sources
/// `#import` a module that auto-links a static Objective-C library. Likely
/// `crates/bald-macho-driver-load/src/lib.rs` (`add_autolinked_libraries`
/// passes `request.options.objc_load` to `load_resolved_input`).
#[test]
fn objc_flag_does_not_load_members_of_auto_linked_archives() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let libs = t.path("libs");
    write_stub(&libs, "libobjc.tbd", "/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache");
    let objc = format!("-L{}", libs.display());
    for arch in ["arm64", "x86_64"] {
        let main = compile_with_module(
            &t,
            arch,
            &format!("main_{arch}.c"),
            "#include <foo.h>\nint main(void) { return 0; }\n",
        );
        let cat = t.compile(
            &["clang", "-target", &target(arch)],
            &format!("cat_{arch}.m"),
            "__attribute__((objc_root_class)) @interface Root @end\n@implementation Root @end\n\
             @interface Cat : Root @end\n@implementation Cat\n+ (int)x { return 1; }\n@end\n\
             int unrelated_c(void) { return 4; }\n",
            &["-O1"],
        );
        let archdir = t.path(&format!("a_{arch}"));
        std::fs::create_dir_all(&archdir).unwrap();
        t.archive(&format!("a_{arch}/libfoo.a"), &[&cat]);
        let dir = format!("-L{}", archdir.display());
        let (path, out) = link(&t, &format!("objc_{arch}"), arch, &[&main], &[&dir, &objc, "-lobjc", "-ObjC"]);
        assert!(out.status.success(), "{arch}: {}", String::from_utf8_lossy(&out.stderr));
        let names = defined_names(&path);
        assert!(
            !names.iter().any(|n| n == "_OBJC_CLASS_$_Cat" || n == "_unrelated_c"),
            "{arch}: `-ObjC` does not apply to the auto-linked libfoo.a, so ld64 and ld64.lld 23 leave its \
             unreferenced Objective-C member out; bald loaded it: defined {names:?}"
        );
    }
}
