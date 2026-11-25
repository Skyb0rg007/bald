#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 18): differential fuzzing of wasm-ld
//! LTO combined with PIC/dynamic linking (side modules, PIE main modules,
//! GOT.mem/GOT.func references across modules, weak symbols, export lists,
//! `--unresolved-symbols=import-dynamic`, `-Bsymbolic`, TLS, GC and data
//! segment options) and static memory/table layout options, comparing bald
//! with the pinned LLD 23 wasm-ld through a two-module loader.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// Compiles C `source` at -O2 for `target` with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O2", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).arg("-o").arg(out).output().unwrap()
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

/// The module's imports as `module.name`, in section order.
fn imports(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut imports = Vec::new();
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
        }
        at = end;
    }
    imports
}

/// Severity: rejection. Input: compiler-generated (round-18 LTO x PIC fuzzer
/// seeds 9086 and 10170: a PIE main module built with `--no-gc-sections`
/// kept a dead weak function and with it a GOT import wasm-ld does not have).
///
/// wasm-ld 23 tells LTO a definition is visible outside the IR only when a
/// regular object uses it or it is exported; in a `-pie` main module without
/// `--export-dynamic` nothing is exported by default, so an unused weak
/// default-visibility bitcode function is internalized and deleted by LTO,
/// whatever `--gc-sections` says, and its references vanish with it. With a
/// `-fPIC -fvisibility=default -flto` / `-flto=thin` object holding
/// `__attribute__((weak)) void report_error(const char *msg) {
/// platform_log(msg); }` (a default error hook nothing calls) next to the
/// exported `run`, `-pie --experimental-pic --import-memory --no-entry
/// --export=run --no-gc-sections` links with the reference (no import of
/// `platform_log`). bald marks every public weak definition of PIC output as
/// visible to regular objects, so LTO keeps `report_error`, and the link
/// fails with "undefined symbol: platform_log"; with
/// `--unresolved-symbols=import-dynamic` it links but the PIE gains a strong
/// `env.platform_log` import that the host must supply before the module can
/// instantiate. A strong unused function, or a native object, matches the
/// reference, as does `-shared` (where the weak hook is exported anyway).
/// Same in wasm64 (`-mwasm64`). Likely `crates/bald-wasm-lto/src/lto.rs`
/// (the `visible` resolution bit: `opts.pic() && kind == 0x300 && public`
/// applies to PIE output, where wasm-ld exports nothing without
/// `--export-dynamic`).
#[test]
fn pie_lto_drops_unexported_weak_function_without_gc_sections() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let source = "void platform_log(const char *msg);\n\
                  __attribute__((weak)) void report_error(const char *msg) { platform_log(msg); }\n\
                  int run(void) { return 42; }\n";
    let mut failures = Vec::new();
    for (target, extra) in [("wasm32-unknown-unknown", None), ("wasm64-unknown-unknown", Some("-mwasm64"))] {
        for lto in ["-flto=full", "-flto=thin"] {
            let object = wasm_compile(
                dir,
                target,
                &format!("hook_{}_{}", &target[..6], &lto[6..]),
                source,
                &["-fPIC", "-fvisibility=default", lto],
            );
            for dynamic in [false, true] {
                let mut args: Vec<&OsStr> = extra.iter().map(OsStr::new).collect();
                args.extend(
                    ["--experimental-pic", "-pie", "--import-memory", "--no-entry", "--export=run", "--no-gc-sections"]
                        .map(OsStr::new),
                );
                if dynamic {
                    args.push(OsStr::new("--unresolved-symbols=import-dynamic"));
                }
                args.push(object.as_os_str());
                let reference = dir.join("ref.wasm");
                let ours = dir.join("bald.wasm");
                let ref_output = wasm_link(true, &args, &reference);
                assert!(
                    ref_output.status.success(),
                    "{target} {lto}: wasm-ld failed: {}",
                    String::from_utf8_lossy(&ref_output.stderr)
                );
                let ref_imports = imports(&reference);
                assert!(
                    !ref_imports.iter().any(|name| name.ends_with("platform_log")),
                    "{target} {lto}: wasm-ld drops report_error: {ref_imports:?}"
                );
                let bald_output = wasm_link(false, &args, &ours);
                let case = format!("{target} {lto}{}", if dynamic { " import-dynamic" } else { "" });
                if !bald_output.status.success() {
                    failures
                        .push(format!("{case}: bald failed: {}", String::from_utf8_lossy(&bald_output.stderr).trim()));
                } else if imports(&ours) != ref_imports {
                    failures.push(format!("{case}: bald imports {:?}", imports(&ours)));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "wasm-ld 23 lets LTO delete the unexported, unused weak report_error of a PIE (also with \
         --no-gc-sections), so platform_log is never needed; bald kept it: {failures:?}"
    );
}
