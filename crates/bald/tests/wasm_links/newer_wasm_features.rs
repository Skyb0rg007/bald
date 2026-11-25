#![cfg(target_os = "linux")]
use std::ffi::OsStr;

use crate::support::{leb, sections, wasm_compile, wasm_link, wasm_name};
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// A scratch directory, when clang, llvm-mc and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-mc"] {
        if !available(tool) {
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

/// Wasm-ld exports only symbols of its global symbol table
/// (`Writer::calculateExports` walks `symtab->symbols()`), so an `export_name`
/// on a local (static) function is ignored: the function is neither exported
/// nor kept alive by it. LLD 23.1.1 links the repro below to a module exporting
/// only `memory` and `gx`.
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
