#![cfg(target_os = "linux")]
//! Mach-O and WebAssembly audit regressions (round 17): a sweep of the
//! round-16 repairs to Mach-O weak-import / dead-strip resolution and to
//! WebAssembly export binding and mixed-LTO weak references, by re-running
//! the round-14/15/16 differential fuzzers against the pinned LLD 23 and by
//! varying the repaired cases across input kinds (native vs full/thin LTO),
//! architectures and output kinds.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{dylib_commands, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;

/// A stand-in SDK root with libSystem and a `liblog` text stub.
fn macho_sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    for (file, install, symbols) in [
        ("libSystem.tbd", "/usr/lib/libSystem.B.dylib", "dyld_stub_binder"),
        ("liblog.tbd", "/usr/lib/liblog.dylib", "_log_event, _log_optional"),
    ] {
        std::fs::write(
            root.join("usr/lib").join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

/// The load commands naming `/usr/lib/liblog.dylib` in the image `linker`
/// writes for `inputs` and `flags`.
fn liblog_loads(linker: &Path, arch: &str, root: &Path, out: &Path, inputs: &[&Path], flags: &[&str]) -> Vec<u32> {
    let output = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(inputs)
        .args(["-llog", "-lSystem"])
        .args(flags)
        .output()
        .unwrap();
    assert_success(&output, "ld64.lld link");
    let data = std::fs::read(out).unwrap();
    assert!(symbol_table(&data).iter().any(|s| s.name == "_main"), "{} has a main", out.display());
    dylib_commands(&data).into_iter().filter(|c| c.name == "/usr/lib/liblog.dylib").map(|c| c.cmd).collect()
}

/// Severity: runtime. Input: compiler-generated (round-16 repair sweep:
/// the `-dead_strip`/`-dead_strip_dylibs` rule of
/// `audit15_machostrip::dead_strip_dylibs_keeps_a_dylib_referenced_only_from_stripped_code`
/// with the dead code in an LTO object instead of a native one).
///
/// ld64.lld 23 decides whether a dylib is used, and whether it is loaded
/// weakly, from symbol resolution, which includes the undefined symbols of
/// bitcode files: a dylib that resolved a bitcode file's reference is
/// referenced, and a strong bitcode reference makes the import strong, even
/// when LTO later drops the function that made it. With a native `main.o`
/// and a `-flto` / `-flto=thin` `util.o` whose `debug_dump` (called by
/// nothing) calls `log_event` and `log_optional` from `liblog.dylib`:
/// `-dead_strip_dylibs` (even without `-dead_strip`: LTO internalizes and
/// drops `debug_dump` in an executable) keeps `LC_LOAD_DYLIB
/// /usr/lib/liblog.dylib` in the reference, bald drops it (so the library and its initializers are not
/// loaded); and with `main.o` referring to `log_optional` only through a
/// `weak_import` declaration, `-dead_strip` gives `LC_LOAD_DYLIB` and a
/// strong `_log_optional` import in the reference, but bald emits
/// `LC_LOAD_WEAK_DYLIB` with a weak import, so dyld starts the program
/// without the library. arm64 and x86_64. The round-16 repair counts
/// references of stripped native code (and patches only the LTO-generated
/// object's own weak undefineds), not references that LTO removed. Likely
/// `crates/bald-macho-link/src/lib.rs` (`resolved_imports` is built from
/// the post-LTO objects, and only under `-dead_strip`) and
/// `crates/bald-macho-driver-lto` (`strong_imports` is not applied to
/// native objects' weak references).
#[test]
fn lto_dropped_references_still_count_for_dylib_use_and_weak_import() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = macho_sdk(&t);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let plain = t.compile(
            &["clang", "-target", &target],
            &format!("plain_{arch}.c"),
            "int use(int);\nint main(int argc, char **argv) { return use(argc); }\n",
            &["-O1"],
        );
        let weak = t.compile(
            &["clang", "-target", &target],
            &format!("weak_{arch}.c"),
            "int use(int);\nint log_optional(int) __attribute__((weak_import));\n\
             int main(int argc, char **argv) { return (log_optional ? log_optional(argc) : 0) + use(argc); }\n",
            &["-O1"],
        );
        for lto in ["-flto=full", "-flto=thin"] {
            let tag = format!("{arch}_{}", &lto[6..]);
            let util = t.compile(
                &["clang", "-target", &target],
                &format!("util_{tag}.c"),
                "int log_event(int);\nint log_optional(int);\nint use(int x) { return x; }\n\
                 int debug_dump(int x) { return log_event(x) + log_optional(x); }\n",
                &["-O1", lto],
            );
            for (case, main, flags, expected) in [
                ("dead_strip_dylibs", &plain, &["-dead_strip_dylibs"][..], LC_LOAD_DYLIB),
                ("dead_strip weak_import", &weak, &["-dead_strip"][..], LC_LOAD_DYLIB),
            ] {
                let inputs = [main.as_path(), util.as_path()];
                let ours = format!("bald_{tag}_{}", case.replace(' ', "_"));
                let theirs = format!("ref_{tag}_{}", case.replace(' ', "_"));
                let r = liblog_loads(&reference, arch, &root, &t.path(&theirs), &inputs, flags);
                assert_eq!(r, [expected], "{tag} {case}: ld64.lld 23 loads liblog strongly");
                let b = liblog_loads(&bald_executable(), arch, &root, &t.path(&ours), &inputs, flags);
                if b != r {
                    let kinds: Vec<_> = b
                        .iter()
                        .map(|&c| if c == LC_LOAD_WEAK_DYLIB { "LC_LOAD_WEAK_DYLIB" } else { "other" })
                        .collect();
                    failures.push(format!("{tag} {case}: bald {kinds:?}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "util.o's bitcode refers to liblog.dylib strongly, so ld64.lld 23 keeps an ordinary LC_LOAD_DYLIB even after \
         LTO drops debug_dump; bald dropped or weakened it: {failures:?}"
    );
}

/// References bound to another input's IR definition did not use a dylib.
/// Losing both the definition and its dead caller during LTO must not turn
/// that original reference into a demand for a same-named dylib export.
#[test]
fn dropped_ir_definitions_do_not_turn_internal_references_into_dylib_use() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let root = macho_sdk(&t);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let compiler = ["clang", "-target", "x86_64-apple-macos11"];
    let main = t.compile(&compiler, "main.c", "int use(int); int main(int x, char **p) { return use(x); }", &["-O1"]);
    for mode in ["-flto=full", "-flto=thin"] {
        let definitions = t.compile(
            &compiler,
            "definitions.c",
            "int use(int x) { return x; } int log_event(int x) { return x + 3; }",
            &["-O1", mode],
        );
        let references = t.compile(
            &compiler,
            "references.c",
            "int log_event(int); int other(int x) { return log_event(x); }",
            &["-O1", mode],
        );
        let inputs = [main.as_path(), definitions.as_path(), references.as_path()];
        for (label, linker) in [("reference", reference.clone()), ("bald", bald_executable())] {
            let loads = liblog_loads(&linker, "x86_64", &root, &t.path(label), &inputs, &["-dead_strip_dylibs"]);
            assert!(loads.is_empty(), "{label} {mode}: input definitions satisfied log_event before LTO");
        }
    }
}

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles C `source` at -O1 for `target` with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(reference: bool, args: &[&std::ffi::OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let output = command.args(args).arg("-o").arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "{} failed: {}",
        if reference { "wasm-ld" } else { "bald" },
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn wasm_name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

fn limits(bytes: &[u8], at: &mut usize) {
    let flags = bytes[*at];
    *at += 1;
    leb(bytes, at);
    if flags & 1 != 0 {
        leb(bytes, at);
    }
}

/// (imports as `module.name`, export names), in section order.
fn imports_exports(module: &Path) -> (Vec<String>, Vec<String>) {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let (mut imports, mut exports) = (Vec::new(), Vec::new());
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 2 {
            for _ in 0..leb(&bytes, &mut at) {
                let module = wasm_name(&bytes, &mut at);
                let field = wasm_name(&bytes, &mut at);
                imports.push(format!("{module}.{field}"));
                let kind = bytes[at];
                at += 1;
                match kind {
                    0 => {
                        leb(&bytes, &mut at);
                    }
                    1 => {
                        at += 1;
                        limits(&bytes, &mut at);
                    }
                    2 => limits(&bytes, &mut at),
                    3 => at += 2,
                    _ => {
                        at += 1;
                        leb(&bytes, &mut at);
                    }
                }
            }
        } else if id == 7 {
            for _ in 0..leb(&bytes, &mut at) {
                exports.push(wasm_name(&bytes, &mut at));
                at += 1;
                leb(&bytes, &mut at);
            }
        }
        at = end;
    }
    (imports, exports)
}

/// Severity: runtime. Input: compiler-generated (round-16 repair sweep of
/// `audit14_wasmresolve::bitcode_strong_reference_keeps_symbol_strongly_undefined`,
/// with the weak reference in a native object and the strong one in
/// bitcode that LTO removes).
///
/// wasm-ld 23 merges symbol binding at resolution time: an undefined
/// symbol stays strong once any input (native or bitcode) refers to it
/// strongly, whatever LTO later keeps. With a native `main.o` testing an
/// optional host function (`__attribute__((weak)) int hook(int); ...
/// hook ? hook(1) : 7`) and a `-flto` / `-flto=thin` `util.o` whose
/// unexported `other` calls `hook` normally, `--no-entry --export=main
/// --allow-undefined` makes the reference import `env.hook` (a strong
/// undefined function), so `main` calls the host's `hook`. bald leaves
/// `hook` a weak undefined, imports nothing and `main` returns 7: the
/// module silently stops calling the host function. Same in wasm64
/// (`-mwasm64`); with a native `util.o` bald matches the reference. The round-16 repair clears the weak flag only on the LTO-generated
/// object's own undefined symbols; the native object's weak reference is
/// left weak when the strong reference disappears in LTO. Likely
/// `crates/bald-wasm-archive-lto/src/lib.rs` (`strong_references` applied
/// only to generated objects).
#[test]
fn native_weak_reference_stays_strong_after_lto_drops_the_strong_one() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let mut failures = Vec::new();
    for (target, extra) in [("wasm32-unknown-unknown", None), ("wasm64-unknown-unknown", Some("-mwasm64"))] {
        let main = wasm_compile(
            dir,
            target,
            &format!("main_{target}"),
            "__attribute__((weak)) int hook(int);\nint main(void) { return hook ? hook(1) : 7; }\n",
            &[],
        );
        for lto in ["-flto=full", "-flto=thin"] {
            let util = wasm_compile(
                dir,
                target,
                &format!("util_{target}_{}", &lto[6..]),
                "int hook(int);\nint other(int x) { return hook(x); }\n",
                &[lto],
            );
            let mut args: Vec<&std::ffi::OsStr> = extra.iter().map(std::ffi::OsStr::new).collect();
            args.extend(["--no-entry", "--export=main", "--allow-undefined"].map(std::ffi::OsStr::new));
            args.extend([main.as_os_str(), util.as_os_str()]);
            let reference = dir.join("ref.wasm");
            let ours = dir.join("bald.wasm");
            wasm_link(true, &args, &reference);
            wasm_link(false, &args, &ours);
            let (ref_imports, _) = imports_exports(&reference);
            assert!(ref_imports.contains(&"env.hook".to_owned()), "{target} {lto}: wasm-ld imports env.hook");
            let (bald_imports, _) = imports_exports(&ours);
            if bald_imports != ref_imports {
                failures.push(format!("{target} {lto}: bald imports {bald_imports:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "util.o's bitcode refers to hook strongly, so wasm-ld 23 imports env.hook; bald kept main.o's weak \
         reference weak and left hook null: {failures:?}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (round-16 repair sweep
/// of `audit14_wasmresolve::shared_library_exports_weak_export_name_function_once`;
/// round-17 fuzzer seeds 500102, 500163, 500179, 500474, 500477, 500495,
/// 500774 all reduce to it).
///
/// wasm-ld 23 exports a function carrying `export_name` under that name
/// only, also in a `-shared` side module and also when another object
/// refers to the function weakly. With a `-fPIC -fvisibility=default`
/// `lib.o` defining `__attribute__((export_name("api"))) int impl(int)`
/// (strong) and `user.o` declaring `__attribute__((weak)) int impl(int)`
/// and calling `impl ? impl(x) * 2 : 0`, `-shared` gives the exports
/// `__wasm_call_ctors, other, api` (either input order). bald also exports
/// `impl`, so the side module offers a global symbol the reference library
/// does not have: a dynamic loader resolves the library's own
/// `GOT.func.impl` import (and other modules' references to `impl`) to it,
/// whereas with the reference `impl` stays null and the guarded call is
/// skipped (seed 500163 prints different output under an emscripten-style
/// loader). The round-14 test that the repair made pass covers only a weak
/// `export_name` definition; its documentation already named this
/// weak-reference case. `-pie --export-dynamic` and executables agree.
/// Likely `crates/bald-wasm-gc-walk/src/lib.rs` (the shared-library
/// export of default-visibility symbols reached through the weak
/// reference ignores the definition's `export_name`).
#[test]
fn shared_library_does_not_export_export_name_function_by_symbol_name_for_a_weak_reference() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let flags = ["-fPIC", "-fvisibility=default"];
    let target = "wasm32-unknown-unknown";
    let lib = wasm_compile(
        dir,
        target,
        "lib",
        "__attribute__((export_name(\"api\"))) int impl(int x) { return x + 1; }\n",
        &flags,
    );
    let user = wasm_compile(
        dir,
        target,
        "user",
        "__attribute__((weak)) int impl(int);\nint other(int x) { return impl ? impl(x) * 2 : 0; }\n",
        &flags,
    );
    let mut failures = Vec::new();
    for inputs in [[&user, &lib], [&lib, &user]] {
        let args = [std::ffi::OsStr::new("-shared"), inputs[0].as_os_str(), inputs[1].as_os_str()];
        let reference = dir.join("ref.wasm");
        let ours = dir.join("bald.wasm");
        wasm_link(true, &args, &reference);
        wasm_link(false, &args, &ours);
        let (_, ref_exports) = imports_exports(&reference);
        assert!(!ref_exports.contains(&"impl".to_owned()), "wasm-ld exports impl as api only: {ref_exports:?}");
        let (_, bald_exports) = imports_exports(&ours);
        if bald_exports != ref_exports {
            failures.push(format!("reference {ref_exports:?}, bald {bald_exports:?}"));
        }
    }
    assert!(failures.is_empty(), "an export_name function is exported under that name only: {failures:?}");
}

/// Compiles C `source` for x86_64 macOS at -O1 with `-fcommon` into `dir/name.o`.
fn clang_macho_common(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=x86_64-apple-macos11", "-O1", "-fcommon", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links a dylib with bald's ld64.lld personality (`--incremental`) and
/// returns `--stats`.
fn ld64_incremental(dir: &Path, cache: &str, out: &Path, inputs: &[&Path]) -> String {
    let link = dir.join("ld64.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let output = Command::new(&link)
        .env("BALD_CACHE", cache)
        .args(["--stats", "--incremental", "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"])
        .args(inputs)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Severity: runtime. Input: compiler-generated (round-16 repair sweep of
/// `audit16_incrfuzz_nonelf::macho_patch_lets_a_new_weak_definition_preempt_an_archive_member`,
/// with a tentative definition instead of a weak one).
///
/// ld64 and ld64.lld 23 search an archive only for names that are still
/// undefined, and a tentative (common) definition is not undefined: with
/// `m0.o` reading `extern int g`, `m1.o` and `libm.a(m2.o)` defining
/// `int g = 77` (plus `f`), a fresh link extracts `m2.o` while `m1.o` has
/// no `g`, but once `m1.o` (built with `-fcommon`, as legacy C projects
/// are) gains `int g;`, ld64.lld 23 and bald with `BALD_CACHE=0` leave
/// `m2.o` out and `_g` is a zero-filled `__DATA,__common` symbol. Bald's
/// Mach-O `--incremental` patch takes this edit (`patch-link`) and keeps
/// `m2.o`: the relinked dylib still contains `_f` and binds `g` to the
/// archive's `__DATA,__data` copy, so `run()` returns 77 instead of 0 and
/// the member's constructors and other definitions stay in the image.
/// The round-16 repair declines the patch for a new loose *weak*
/// definition of a name an archive member supplied, but not for a new
/// common symbol. Same on arm64 and for executables. Likely
/// `crates/bald-macho-incr-place/src/place.rs` (the archive-preemption
/// check only runs for `is_weak_def() && is_defined_sect()` symbols).
#[test]
fn macho_patch_lets_a_new_common_definition_preempt_an_archive_member() {
    if !tool_available("clang") || !tool_available("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let m0 = clang_macho_common(dir, "m0", "extern int g;\nint run(void) { return g; }\n");
    let m1 = clang_macho_common(dir, "m1", "int unrelated(int x) { return x; }\n");
    let m2 = clang_macho_common(dir, "m2", "int g = 77;\nint f(int x) { return x * 79 + 4989; }\n");
    let archive = dir.join("libm.a");
    let ar = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&m2).output().unwrap();
    assert!(ar.status.success());
    let image = dir.join("out.dylib");
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    let inputs = [m0.as_path(), m1.as_path(), archive.as_path()];
    ld64_incremental(dir, cache, &image, &inputs);
    clang_macho_common(dir, "m1", "int unrelated(int x) { return x; }\nint g;\n");
    let stats = ld64_incremental(dir, cache, &image, &inputs);
    let fresh_dir = dir.join("fresh");
    std::fs::create_dir(&fresh_dir).unwrap();
    let fresh = fresh_dir.join("out.dylib");
    ld64_incremental(dir, "0", &fresh, &inputs);
    let has_f = |path: &Path| symbol_table(&std::fs::read(path).unwrap()).iter().any(|s| s.name == "_f");
    assert!(!has_f(&fresh), "a fresh link leaves libm.a(m2.o) out once m1.o has a common g");
    assert!(!has_f(&image), "the relinked dylib must not keep libm.a(m2.o) (its _f) like a fresh link\n{stats}");
}
