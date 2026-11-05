#![cfg(target_os = "linux")]
//! Mach-O symbol-resolution audit regressions (round 14), found by
//! differential fuzzing of bald as ld64.lld against the pinned ld64.lld 23
//! (random objects, archives, LTO members and dylibs; structural oracle on
//! binds, rebases, exports and loaded archive members).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{dylib_commands, read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A TAPI v4 text stub at `<root><install>` (with a `.tbd` suffix).
fn write_stub(root: &Path, install: &str, symbols: &str, extra: &str) -> PathBuf {
    let path = root.join(install.trim_start_matches('/').replace(".B.dylib", ".tbd").replace(".dylib", ".tbd"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\n\
             current-version: 1\n{extra}exports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
        ),
    )
    .unwrap();
    path
}

/// A stand-in SDK root holding a libSystem stub.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    write_stub(&root, "/usr/lib/libSystem.B.dylib", "_puts, dyld_stub_binder", "");
    std::fs::write(
        root.join("usr/lib/libobjc.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libobjc.A.dylib'\n\
             current-version: 228\nexports:\n  - targets: {TARGETS}\n    symbols: [ _objc_msgSend ]\n    \
             objc-classes: [ NSObject ]\n...\n"
        ),
    )
    .unwrap();
    root
}

fn run_linker(program: &Path, arch: &str, root: &Path, out: &Path, inputs: &[&Path]) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(inputs)
        .arg("-lSystem")
        .output()
        .unwrap()
}

/// `llvm-ar rcs` (GNU ar indexes only the bitcode members of a mixed archive).
fn archive(t: &Md, name: &str, members: &[&Path]) -> PathBuf {
    let path = t.path(name);
    let out = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
    assert_success(&out, "llvm-ar");
    path
}

/// Whether the image's symbol table defines `name` (any section symbol).
fn defines(path: &Path, name: &str) -> bool {
    symbol_table(&std::fs::read(path).unwrap()).iter().any(|s| s.name == name && s.n_type & 0x0e == 0x0e)
}

/// Severity: runtime. Input: compiler-generated.
///
/// ld64 and ld64.lld 23 load a dylib's re-exported libraries when they load
/// the dylib, so the re-exported library's symbols are defined from that
/// point on, and an archive member that also defines one of them is not
/// loaded for it. With `main.o libfoo.dylib libvendor.a libbar.dylib`, where
/// `libfoo` re-exports the public `/usr/lib/libbar.dylib` (as libc++
/// re-exports libc++abi) and an `-flto` (full or thin) `libvendor.a(hash.o)`
/// vendors its own copy of `bar_hash`, both import `_bar_hash` from libbar
/// and leave `hash.o` in the archive. bald (arm64 and x86_64, binary or text
/// stubs) loads the bitcode member and links `main`'s call to the vendored
/// copy, defining `_bar_hash` and `_vendor_marker` in the image. The same
/// link with a native member, or without the explicit `libbar.dylib` after
/// the archive, matches the reference; so bald seems to place the
/// re-exported library at its later explicit command-line position when it
/// selects bitcode archive members. A different function runs at run time
/// (and the executable exports a symbol it should import). Likely
/// `crates/bald-macho-driver-load` / `crates/bald-macho-driver-lto` (bitcode
/// archive member selection against dylib providers); distinct from
/// `audit5_macho::bitcode_archive_member_is_not_loaded_for_a_name_an_earlier_archive_provides`,
/// whose dylib-before-archive case now passes.
#[test]
fn bitcode_archive_member_is_not_loaded_for_a_name_a_reexported_dylib_provides() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let foo = write_stub(
        &root,
        "/usr/lib/libfoo.dylib",
        "_foo_init",
        &format!("reexported-libraries:\n  - targets: {TARGETS}\n    libraries: [ '/usr/lib/libbar.dylib' ]\n"),
    );
    let bar = write_stub(&root, "/usr/lib/libbar.dylib", "_bar_hash", "");
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let target = format!("{arch}-apple-macos11");
            let main = t.compile(
                &["clang", "-target", &target],
                &format!("main_{tag}.c"),
                "int bar_hash(int);\nint main(void) { return bar_hash(7); }\n",
                &["-O1"],
            );
            let hash = t.compile(
                &["clang", "-target", &target],
                &format!("hash_{tag}.c"),
                "int vendor_marker = 1;\nint bar_hash(int x) { return x * 31 + vendor_marker; }\n",
                &["-O1", lto],
            );
            let vendor = archive(&t, &format!("libvendor_{tag}.a"), &[&hash]);
            let inputs = [main.as_path(), foo.as_path(), vendor.as_path(), bar.as_path()];
            let reference = t.path(&format!("ref_{tag}"));
            let out = run_linker(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &inputs);
            assert_success(&out, "reference ld64.lld");
            assert!(!defines(&reference, "_bar_hash"), "{tag}: reference imports _bar_hash");
            let ours = t.path(&format!("bald_{tag}"));
            let out = run_linker(&bald_executable(), arch, &root, &ours, &inputs);
            assert_success(&out, "bald");
            if defines(&ours, "_bar_hash") || defines(&ours, "_vendor_marker") {
                failures.push(tag);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "libfoo.dylib re-exports libbar.dylib's _bar_hash before libvendor.a is searched, so ld64.lld 23 imports \
         it and leaves the bitcode member hash.o out; bald loaded hash.o and bound main to its copy: {failures:?}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// ld64 and ld64.lld 23 search archives in command-line order and member
/// order, and load a member for a name that is still undefined when it is
/// searched, whether the member is native or LLVM bitcode. With
/// `main.o libhooks.a`, `main` calling `hook` and `other`, where native
/// `libhooks.a(fast.o)` defines a strong `hook` and the `-flto` (full or
/// thin) `libhooks.a(default.o)` after it a `__attribute__((weak))` default
/// `hook` beside `other`, both load `fast.o` for `hook` and `default.o` for
/// `other`, and the strong `hook` wins (the same with `fast.o` and
/// `default.o` in two archives, `libfast.a libdefault.a`). bald (arm64 and
/// x86_64) loads only the bitcode `default.o`, whose weak `hook` then
/// satisfies the name, so `fast.o` stays out and the program calls the weak
/// default. The all-native link (round 6's
/// `audit6_macho::archive_members_are_extracted_in_command_line_order`) is
/// now correct; the bitcode member still takes precedence over the earlier
/// native provider. Found by differential fuzzing (an archive mixing a
/// native override object with an LTO-built object of weak defaults).
/// Likely the bitcode archive selection in `crates/bald-macho-driver-load`
/// / `crates/bald-macho-driver-lto`; it may share a root cause with
/// `bitcode_archive_member_is_not_loaded_for_a_name_a_reexported_dylib_provides`
/// (bitcode members chosen outside command-line order).
#[test]
fn native_archive_member_before_a_bitcode_weak_default_is_loaded() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let target = format!("{arch}-apple-macos11");
            let cc = |name: &str, src: &str, flags: &[&str]| {
                t.compile(&["clang", "-target", &target], &format!("{name}_{tag}.c"), src, flags)
            };
            let main =
                cc("main", "int hook(void), other(void);\nint main(void) { return hook() + other(); }\n", &["-O1"]);
            let fast = cc("fast", "int fast_marker = 1;\nint hook(void) { return 43; }\n", &["-O1"]);
            let default = cc(
                "default",
                "__attribute__((weak)) int hook(void) { return 42; }\nint other(void) { return 0; }\n",
                &["-O1", lto],
            );
            let one = archive(&t, &format!("libhooks_{tag}.a"), &[&fast, &default]);
            let libfast = archive(&t, &format!("libfast_{tag}.a"), &[&fast]);
            let libdefault = archive(&t, &format!("libdefault_{tag}.a"), &[&default]);
            for (kind, inputs) in [
                ("one", vec![main.as_path(), one.as_path()]),
                ("two", vec![main.as_path(), libfast.as_path(), libdefault.as_path()]),
            ] {
                let reference = t.path(&format!("ref_{kind}_{tag}"));
                let out = run_linker(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &inputs);
                assert_success(&out, "reference ld64.lld");
                assert!(defines(&reference, "_fast_marker"), "{tag} {kind}: reference loads fast.o");
                let ours = t.path(&format!("bald_{kind}_{tag}"));
                let out = run_linker(&bald_executable(), arch, &root, &ours, &inputs);
                assert_success(&out, "bald");
                if !defines(&ours, "_fast_marker") {
                    failures.push(format!("{tag} {kind}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "`_hook` is undefined when the archive is searched, so ld64.lld 23 loads the native fast.o (strong hook) \
         before the bitcode default.o; bald loaded only default.o and kept its weak default: {failures:?}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// `-ObjC` loads an archive's Objective-C members (classes or categories)
/// when the archive is read, before any member is pulled for an undefined
/// name: ld64 loads them with the initial inputs and ld64.lld 23 as soon as
/// it opens the archive, so their definitions are in place when lazy
/// members are considered. With `main.o libkit.a -ObjC`, where the `-flto`
/// (full or thin) `libkit.a` holds `fallback.o`, a weak default
/// `kit_version` beside a `fallback_marker` global, and then `category.o`,
/// an Objective-C category on `NSObject` that also defines the real
/// `kit_version`, both link `category.o` and leave `fallback.o` out. bald
/// (arm64 and x86_64) first pulls `fallback.o` for `main`'s `kit_version`
/// and only then loads `category.o` for `-ObjC`, so the fallback member
/// (its data, initializers and other definitions) is linked in; had it
/// defined `kit_version` strongly the link would fail with a duplicate
/// symbol that ld64.lld does not report. Native members, or the category
/// listed first, link as in the reference. `-ObjC` is on by default in
/// Xcode/CocoaPods builds of apps that use static libraries; found by
/// differential fuzzing. Likely the bitcode branch of `-ObjC` archive
/// loading in `crates/bald-macho-driver-load` (`LoadedInput::ArchiveBitcode`
/// handling) or `crates/bald-macho-driver-lto`; distinct from
/// `audit11_macho::objc_flag_loads_bitcode_archive_members_with_swift_sections`
/// (here the category member is recognised, but too late).
#[test]
fn objc_flag_loads_bitcode_category_members_before_lazy_members() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let objc = root.join("usr/lib/libobjc.tbd");
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let target = format!("{arch}-apple-macos11");
            let cc = |name: &str, src: &str, flags: &[&str]| {
                t.compile(
                    &["clang", "-target", &target],
                    &format!("{name}_{tag}.{}", if name == "category" { "m" } else { "c" }),
                    src,
                    flags,
                )
            };
            let main = cc("main", "int kit_version(void);\nint main(void) { return kit_version(); }\n", &["-O1"]);
            let fallback = cc(
                "fallback",
                "__attribute__((used)) int fallback_marker = 1;\n__attribute__((weak)) int kit_version(void) { return fallback_marker; }\n",
                &["-O1", lto],
            );
            let category = cc(
                "category",
                "__attribute__((objc_root_class)) @interface NSObject @end\n\
                 @interface NSObject (Kit) - (int)kitVersion; @end\n\
                 int kit_version(void) { return 2; }\n\
                 @implementation NSObject (Kit) - (int)kitVersion { return kit_version(); } @end\n",
                &["-O1", lto],
            );
            let kit = archive(&t, &format!("libkit_{tag}.a"), &[&fallback, &category]);
            let inputs = [main.as_path(), kit.as_path(), objc.as_path(), Path::new("-ObjC")];
            let reference = t.path(&format!("ref_{tag}"));
            let out = run_linker(&reference_lld_path(Flavor::Ld64Lld), arch, &root, &reference, &inputs);
            assert_success(&out, "reference ld64.lld");
            assert!(!defines(&reference, "_fallback_marker"), "{tag}: reference leaves fallback.o out");
            let ours = t.path(&format!("bald_{tag}"));
            let out = run_linker(&bald_executable(), arch, &root, &ours, &inputs);
            assert_success(&out, "bald");
            if defines(&ours, "_fallback_marker") {
                failures.push(tag);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "-ObjC loads libkit.a(category.o) when the archive is read, so `_kit_version` is defined and ld64.lld 23 \
         never pulls the weak fallback.o; bald pulled fallback.o first: {failures:?}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// A dylib symbol is weak-imported only when every reference to it is weak:
/// ld64 (`-weak_reference_mismatches non-weak`, its default and the only
/// treatment bald documents) and ld64.lld 23 make the import non-weak as
/// soon as one object refers to it normally, and the library stays an
/// ordinary `LC_LOAD_DYLIB`. With two full-LTO (`-flto`) objects, `main.o`
/// declaring `newapi` `__attribute__((weak_import))` (an availability
/// check) and `util.o` calling it unconditionally, ld64.lld binds `_newapi`
/// without `BIND_SYMBOL_FLAGS_WEAK_IMPORT` and loads `libnew.dylib`
/// normally. bald (arm64 and x86_64, both fixup formats) takes the weak flag
/// of the merged LTO module, where the first module's `extern_weak`
/// declaration wins: `_newapi` becomes a weak import (`N_WEAK_REF`) and
/// `libnew.dylib` an `LC_LOAD_WEAK_DYLIB`. With `util.o` first, with ThinLTO
/// or with native objects bald matches the reference. If the library or
/// symbol is missing at run time, dyld launches the program anyway and
/// `util.o`'s call jumps to address 0 instead of dyld reporting the missing
/// symbol. Found by differential fuzzing. Likely the LTO symbol-resolution
/// merge in `crates/bald-macho-driver-lto` (reference weakness should come
/// from the bitcode inputs' symbol tables, not the merged native object).
#[test]
fn full_lto_mixed_weak_and_strong_references_import_strongly() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let libnew = write_stub(&root, "/usr/lib/libnew.dylib", "_newapi", "");
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        for platform in ["11.0", "13.0"] {
            let tag = format!("{arch}_{platform}");
            let target = format!("{arch}-apple-macos{platform}");
            let cc = |name: &str, src: &str| {
                t.compile(&["clang", "-target", &target], &format!("{name}_{tag}.c"), src, &["-O1", "-flto"])
            };
            let main = cc(
                "main",
                "extern int newapi(void) __attribute__((weak_import));\nint use(void);\n\
                 int main(void) { return (newapi ? newapi() : 0) + use(); }\n",
            );
            let util = cc("util", "int newapi(void);\nint use(void) { return newapi(); }\n");
            let inputs = [main.as_path(), util.as_path(), libnew.as_path()];
            for (who, program) in [("ref", reference_lld_path(Flavor::Ld64Lld)), ("bald", bald_executable())] {
                let image = t.path(&format!("{who}_{tag}"));
                let out = Command::new(&program)
                    .env("BALD_CACHE", "0")
                    .args(["-arch", arch, "-platform_version", "macos", platform, platform, "-syslibroot"])
                    .arg(&root)
                    .arg("-o")
                    .arg(&image)
                    .args(inputs)
                    .arg("-lSystem")
                    .output()
                    .unwrap();
                assert_success(&out, who);
                let data = std::fs::read(&image).unwrap();
                let weak_dylib =
                    dylib_commands(&data).iter().any(|c| c.name == "/usr/lib/libnew.dylib" && c.cmd == 0x8000_0018);
                let weak_ref = symbol_table(&data).iter().any(|s| s.name == "_newapi" && s.n_type & 0x0e == 0) && {
                    let desc = Command::new("llvm-nm").arg("-m").arg(&image).output().unwrap();
                    String::from_utf8_lossy(&desc.stdout).lines().any(|l| l.contains("_newapi") && l.contains("weak"))
                };
                if who == "ref" {
                    assert!(!weak_dylib && !weak_ref, "{tag}: reference imports _newapi strongly");
                } else if weak_dylib || weak_ref {
                    failures.push(format!("{tag}: weak dylib {weak_dylib}, weak _newapi {weak_ref}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "util.o refers to _newapi normally, so ld64.lld 23 imports it non-weak from an ordinary LC_LOAD_DYLIB; \
         bald weak-imported it from the merged full-LTO module: {failures:?}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// A tentative (common) definition yields to a regular definition of the
/// same name, and whatever referred to the common symbol then refers to the
/// regular one, which `-dead_strip` must keep live. With `-fcommon`
/// objects, `ptr.o` holding `int counter;` (default visibility) and
/// `int *counter_ptr = &counter;`, and `value.o` the initialized
/// `__attribute__((visibility("hidden"))) int counter = 5;` (a private
/// extern definition beside a header's tentative one), ld64.lld 23 links a
/// `-dylib -dead_strip` image whose exported `counter_ptr` points at the
/// hidden `counter` (value 5). bald (arm64 and x86_64) dead-strips the
/// winning hidden definition and leaves `counter_ptr` holding 0, so
/// `*counter_ptr` reads through a pointer to nowhere (the image base after
/// rebasing) instead of 5. Executables, links without `-dead_strip`, and a
/// hidden or default-visibility pair on both sides link correctly. Found by
/// differential fuzzing (tentative definitions); likely the dead-strip
/// liveness of a common symbol's replacement in a dylib (exported-root
/// marking in `crates/bald-macho-*` dead stripping).
#[test]
fn dead_strip_keeps_a_hidden_definition_that_replaced_a_common_symbol_in_a_dylib() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let ptr = t.compile(
            &["clang", "-target", &target],
            &format!("ptr_{arch}.c"),
            "int counter;\nint *counter_ptr = &counter;\n",
            &["-O1", "-fcommon"],
        );
        let value = t.compile(
            &["clang", "-target", &target],
            &format!("value_{arch}.c"),
            "__attribute__((visibility(\"hidden\"))) int counter = 5;\n",
            &["-O1", "-fcommon"],
        );
        for (who, program) in [("ref", reference_lld_path(Flavor::Ld64Lld)), ("bald", bald_executable())] {
            let image = t.path(&format!("{who}_{arch}.dylib"));
            let out = Command::new(&program)
                .env("BALD_CACHE", "0")
                .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
                .arg(&root)
                .args(["-dylib", "-install_name", "/usr/lib/libcounter.dylib", "-dead_strip", "-o"])
                .arg(&image)
                .arg(&ptr)
                .arg(&value)
                .arg("-lSystem")
                .output()
                .unwrap();
            assert_success(&out, who);
            let data = std::fs::read(&image).unwrap();
            let slot =
                symbol_table(&data).into_iter().find(|s| s.name == "_counter_ptr").expect("_counter_ptr").n_value;
            let pointer =
                read_at_vmaddr(&data, slot, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
            let pointee = read_at_vmaddr(&data, pointer, 4).map(|b| i32::from_le_bytes(b.try_into().unwrap()));
            if who == "ref" {
                assert_eq!(pointee, Some(5), "{arch}: reference counter_ptr -> counter = 5");
            } else if pointee != Some(5) {
                failures.push(format!("{arch}: counter_ptr = {pointer:#x} -> {pointee:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "the hidden `counter = 5` replaces ptr.o's common `counter` and is reached through the exported \
         counter_ptr, so -dead_strip keeps it (ld64.lld 23); bald stripped it: {failures:?}"
    );
}
