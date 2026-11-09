#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (audit 34, WASMFEAT): newer and less common
//! wasm features (exception tags, reference-typed tables, multivalue,
//! memory64, TLS with shared memory, PIC and dylink.0) compared end to end
//! with the pinned LLD 23 wasm-ld.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-mc and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-mc"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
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

/// The exports of a module as `(name, kind)`, in export-section order.
fn exports(module: &[u8]) -> Vec<(String, u8)> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, _, _)| *id == 7) else {
        return Vec::new();
    };
    let mut at = 0;
    let count = leb(payload, &mut at);
    let mut exports = Vec::new();
    for _ in 0..count {
        let name = wasm_name(payload, &mut at);
        let kind = payload[at];
        at += 1;
        leb(payload, &mut at);
        exports.push((name, kind));
    }
    exports
}

/// Severity: wrong-output (extra export).
///
/// Reference rule: wasm-ld exports only symbols of its global symbol table
/// (`Writer::calculateExports` walks `symtab->symbols()`), so an
/// `export_name` on a local (static) function is ignored: the function is
/// neither exported nor kept alive by it. LLD 23.1.1 links the repro below
/// to a module exporting only `memory` and `gx`.
///
/// Repro: `__attribute__((export_name("sx"), used)) static int s(void)` plus
/// a global `export_name("gx")` function, `wasm-ld --no-entry`. Bald also
/// exports `sx` (and keeps `s`). The same happens for a local function with
/// `.export_name` that is live through a call, without `NO_STRIP`.
///
/// Offending code: `crates/bald-wasm-gc-walk/src/lib.rs` (`for (name, index)
/// in &o.exports`), which adds every object EXPORT entry whose first symbol
/// is a local without checking `s.local()`.
#[test]
fn lld_local_export_name_is_not_exported() {
    let Some(dir) = wasm_setup() else { return };
    let object = wasm_compile(
        dir.path(),
        "en",
        "__attribute__((export_name(\"sx\"), used)) static int s(void) { return 1; }\n\
         __attribute__((export_name(\"gx\"))) int g(void) { return 2; }\n",
        &["-O2"],
    );
    let args = [object.as_os_str(), OsStr::new("--no-entry")];
    let reference = exports(&wasm_link(true, &args, &dir.path().join("lld.wasm")));
    let ours = exports(&wasm_link(false, &args, &dir.path().join("bald.wasm")));
    assert_eq!(reference, [("memory".to_owned(), 2), ("gx".to_owned(), 0)]);
    assert_eq!(ours, reference);
}
