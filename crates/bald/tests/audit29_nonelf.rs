#![cfg(target_os = "linux")]
//! Non-ELF audit regressions (round 29): wasm-ld `--wrap` of aliases and of
//! exported definitions, compared with the pinned LLD 23 wasm-ld, and the
//! weak-import strength of cached Mach-O `--incremental` patches.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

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

/// Compiles C `source` for wasm32 with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links with the reference wasm-ld or bald and returns the module bytes.
fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Vec<u8> {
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
    std::fs::read(out).unwrap()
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
    let len = leb(bytes, at) as usize;
    let name = String::from_utf8_lossy(&bytes[*at..*at + len]).into_owned();
    *at += len;
    name
}

/// The payload of each section, with custom sections keyed by name.
fn sections(module: &[u8]) -> Vec<(u8, String, &[u8])> {
    let mut at = 8;
    let mut out = Vec::new();
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut payload = at;
        let name = if id == 0 { wasm_name(module, &mut payload) } else { String::new() };
        out.push((id, name, &module[payload..end]));
        at = end;
    }
    out
}

/// The export names of a module, in export-section order.
fn export_names(module: &[u8]) -> Vec<String> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, _, _)| *id == 7) else {
        return Vec::new();
    };
    let mut at = 0;
    let count = leb(payload, &mut at);
    let mut names = Vec::new();
    for _ in 0..count {
        names.push(wasm_name(payload, &mut at));
        at += 1;
        leb(payload, &mut at);
    }
    names
}

/// The function names of the `name` section, by function index.
fn function_names(module: &[u8]) -> Vec<(u64, String)> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, name, _)| *id == 0 && name == "name") else {
        return Vec::new();
    };
    let mut at = 0;
    while at < payload.len() {
        let kind = payload[at];
        at += 1;
        let size = leb(payload, &mut at) as usize;
        let end = at + size;
        if kind == 1 {
            let count = leb(payload, &mut at);
            return (0..count)
                .map(|_| {
                    let index = leb(payload, &mut at);
                    (index, wasm_name(payload, &mut at))
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// Severity: wrong-output. Input: compiler-generated (round-29 wasm-ld alias
/// fuzzing: C `__attribute__((alias))` entry points, the glibc/musl
/// `weak_alias`/`strong_alias` idiom, wrapped with `--wrap=<alias>` as test
/// harnesses and allocator shims do).
///
/// wasm-ld names every function in the `name` section after the first
/// symbol its object defines for it. `--wrap=al` only swaps which symbol
/// the names `al`, `__real_al` and `__wrap_al` reach; the body defined as
/// `body`, with `al` an alias of it, is still named `body`. Bald renames
/// every function that a `__real_` alias reaches after the wrapped name, so
/// the aliased body is named `al`. Stack traces (V8/node `at al (wasm://...)`),
/// debuggers, profilers and `wasm-objdump`/`llvm-objdump` disassembly then
/// show the wrong function name; the round-29 fuzzer's DWARF check also
/// pairs the body's `DW_AT_name body` subprogram with no named function.
/// Likely `crates/bald-wasm-finish/src/finish.rs` (the `--wrap` override of
/// the function names, which replaces a body's first-symbol name even when
/// that symbol is not the wrapped one).
#[test]
fn wrapped_alias_keeps_its_body_name_in_the_name_section() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = wasm_compile(
        dir,
        "alias",
        "int body(int x) { return x * 5 + 1; }\n\
         int al(int) __attribute__((alias(\"body\")));\n\
         int __real_al(int);\n\
         int __wrap_al(int x) { return __real_al(x) + 1; }\n\
         __attribute__((export_name(\"go\"))) int go(int a) { return al(a); }\n",
        &["-O0"],
    );
    let args: Vec<&OsStr> = [OsStr::new("--no-entry"), OsStr::new("--wrap=al"), object.as_os_str()].to_vec();
    let reference = function_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(
        reference,
        [(0, "body".to_owned()), (1, "__wrap_al".to_owned()), (2, "go".to_owned())],
        "reference name section"
    );
    let bald = function_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "the aliased body keeps its own name under --wrap of the alias");
}

/// Severity: wrong-output. Input: compiler-generated (round-29 wasm-ld
/// `--wrap` fuzzing: an Emscripten-style side module, `-shared` from
/// `-fPIC` objects with default-visibility API functions, one of which a
/// test or tracing build wraps with `--wrap=other`; the same order shows
/// under `--export-dynamic` and `--export-all`).
///
/// wasm-ld exports symbols in symbol-table insertion order, and `--wrap`
/// only remaps names to the existing symbols: the original definition of
/// `other` keeps its first-seen slot and is exported as `other` before the
/// later `__wrap_other`, giving `first other __wrap_other go`. Bald moves
/// the original definition's export behind its wrapper (`first
/// __wrap_other other go`). docs/compatibility.md promises wasm-ld's export
/// order ("input names in their first-seen order"); `WebAssembly.Module.exports()`
/// and the key order of `instance.exports` seen by JS glue and dynamic
/// loaders differ. Likely `crates/bald-wasm-wrap/src/wrap.rs` (the wrapped
/// definition is renamed `__wrap_` in place and a new `__real_` alias is
/// appended) together with the export ranking in
/// `crates/bald-wasm-emit/src/emit.rs` / `crates/bald-wasm-image-sections`.
#[test]
fn wrapped_definition_export_keeps_its_first_seen_order() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = wasm_compile(
        dir,
        "api",
        "#define API __attribute__((visibility(\"default\")))\n\
         API int first(int x) { return x + 2; }\n\
         API int other(int x) { return x; }\n\
         API int __real_other(int);\n\
         API int __wrap_other(int x) { return __real_other(x) + 1; }\n\
         API int go(int a) { return other(a); }\n",
        &["-O1", "-fPIC"],
    );
    let args: Vec<&OsStr> =
        ["--experimental-pic", "-shared", "--wrap=other"].iter().map(OsStr::new).chain([object.as_os_str()]).collect();
    let reference = export_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(reference, ["__wasm_call_ctors", "first", "other", "__wrap_other", "go"], "reference export order");
    let bald = export_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "the wrapped definition is exported in its first-seen slot");
}

/// The weak-import facts of `name` and of its library: (N_WEAK_REF shown by
/// `llvm-nm -m`, LC_LOAD_WEAK_DYLIB for `library`).
fn weak_import_state(image: &Path, name: &str, library: &str) -> (bool, bool) {
    let symbols = bald_test_support_macho::macho::objdump(&["--macho", "--syms"], image);
    let nm = Command::new("llvm-nm").arg("-m").arg(image).output().unwrap();
    let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
    let line = nm
        .lines()
        .find(|line| line.contains("(undefined)") && line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("no undefined {name}: {nm}\n{symbols}"));
    let headers = bald_test_support_macho::macho::objdump(&["--macho", "--private-headers"], image);
    let mut command = "";
    let mut weak_dylib = None;
    for line in headers.lines().map(str::trim) {
        if let Some(cmd) = line.strip_prefix("cmd ") {
            command = cmd.trim();
        } else if line.starts_with("name ") && line.contains(library) {
            weak_dylib = Some(command == "LC_LOAD_WEAK_DYLIB");
        }
    }
    (line.contains("weak external"), weak_dylib.unwrap_or_else(|| panic!("no load command for {library}: {headers}")))
}

/// Severity: wrong-output. Input: compiler-generated (round-29 Mach-O
/// `--incremental` weak-import fuzzing: an executable linked with
/// `-dead_strip` whose live code takes the address of an
/// `__attribute__((weak_import))` (availability-gated) variable, while
/// another object's unused helper names the same variable without the
/// attribute; an edit deletes that helper's reference).
///
/// ld64.lld decides an import's strength from every object reference,
/// dead-stripped or not, and Bald's full link does the same: with the
/// unused strong reference the import is strong; once the edit removes it,
/// only the weak reference remains, so `_pd0` is a weak import
/// (`N_WEAK_REF`, the `weak_import` bit of the chained import) and
/// `libp.dylib` becomes `LC_LOAD_WEAK_DYLIB`, as ld64.lld 23 writes it.
/// The cached patch keeps the stale strong import and `LC_LOAD_DYLIB`
/// (the reverse edit, adding a dead strong reference, likewise leaves a
/// stale weak import). On an OS whose libp lacks `_pd0` (the reason for
/// `weak_import`) the patched executable fails to launch with a missing
/// symbol instead of seeing NULL. Classic dyld info and both arm64 and
/// x86-64 behave the same. Likely `crates/bald-macho-incr/src/patch.rs` /
/// `crates/bald-macho-incr-linkedit` (patch import strengths and dylib
/// weakness are recomputed from live atoms only, while the full link's
/// policy also counts references from dead atoms).
#[test]
fn incremental_patch_recomputes_weak_import_after_a_dead_strong_reference_is_removed() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: Mach-O tools not available");
        return;
    }
    let t = bald_test_support_macho::macho::Md::new();
    let library = t.path("libp.tbd");
    std::fs::write(
        &library,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libp.dylib'\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _pd0 ]\n...\n",
    )
    .unwrap();
    let main = t.cc_with(
        "main.c",
        "extern int pd0 __attribute__((weak_import));\nint *pa = &pd0;\nint main(void) { return pa ? 1 : 0; }\n",
        &["-O1"],
    );
    let link = |out: &Path, cache: Option<&Path>, helper: &Path| {
        let mut command = Command::new(bald_executable());
        if let Some(cache) = cache {
            command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache);
        } else {
            command.env("BALD_CACHE", "0");
        }
        let output = command
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dead_strip"])
            .arg(&main)
            .arg(helper)
            .arg(&library)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap();
        bald_test_support_macho::macho::assert_success(&output, "bald");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let helper = t.cc_with("helper.c", "extern int pd0;\nint unused(void) { return pd0; }\n", &["-O1"]);
    link(&cached, Some(&cache), &helper);
    assert_eq!(weak_import_state(&cached, "_pd0", "libp.dylib"), (false, false), "a dead strong reference counts");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let helper = t.cc_with("helper.c", "int unused(void) { return 0; }\n", &["-O1"]);
    let stats = link(&cached, Some(&cache), &helper);
    let fresh = t.path("fresh");
    link(&fresh, None, &helper);
    assert_eq!(weak_import_state(&fresh, "_pd0", "libp.dylib"), (true, true), "full link after the edit");
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if reference.exists() {
        let out = t.path("reference");
        let output = Command::new(reference)
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dead_strip"])
            .arg(&main)
            .arg(&helper)
            .arg(&library)
            .arg("-o")
            .arg(&out)
            .output()
            .unwrap();
        bald_test_support_macho::macho::assert_success(&output, "ld64.lld");
        assert_eq!(weak_import_state(&out, "_pd0", "libp.dylib"), (true, true), "ld64.lld after the edit");
    }
    assert_eq!(
        weak_import_state(&cached, "_pd0", "libp.dylib"),
        (true, true),
        "the patched image keeps a stale strong import:\n{stats}"
    );
}
