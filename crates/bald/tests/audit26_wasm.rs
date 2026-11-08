#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 26): wasm-ld personality output
//! features outside LTO (threads and TLS exports, command export wrappers),
//! compared with the pinned LLD 23 wasm-ld.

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

/// Compiles C `source` at -O1 for wasm32 with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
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

/// The export names of a module, in export-section order.
fn export_names(module: &[u8]) -> Vec<String> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        if id == 7 {
            let count = leb(module, &mut at);
            let mut names = Vec::new();
            for _ in 0..count {
                let len = leb(module, &mut at) as usize;
                names.push(String::from_utf8_lossy(&module[at..at + len]).into_owned());
                at += len + 1;
                leb(module, &mut at);
            }
            return names;
        }
        at = end;
    }
    Vec::new()
}

/// Severity: wrong-output. Input: compiler-generated (round-26 wasm-ld
/// output fuzzing of `--shared-memory` reactors: a `--no-entry` module with a
/// C constructor and `_Thread_local` data that exports the TLS runtime the
/// way Rust/wasm-bindgen thread setups do, `--export=__wasm_init_tls
/// --export=__tls_size --export=__tls_align --export=__tls_base`, plus
/// `--export=__heap_base`).
///
/// When constructors exist and nothing calls or exports `__wasm_call_ctors`,
/// wasm-ld wraps every exported function in a `<name>.command_export`
/// function and exports the wrapper instead. The wrappers are new symbols
/// appended to the symbol table, so in wasm-ld 23 every wrapped function
/// export follows all global exports, including the optional linker globals:
/// `__tls_base __tls_size __tls_align __heap_base __wasm_init_tls bump`.
/// Bald moves wrapped exports of input functions to the end, but its sort
/// only recognizes wrappers of input symbols, not the wrapper of the
/// linker-made `__wasm_init_tls`, which keeps its early-synthetic rank and
/// is exported before `__heap_base`. docs/compatibility.md promises
/// wasm-ld's export order; `WebAssembly.Module.exports()` and the
/// `instance.exports` key order seen by JS glue differ. Likely
/// `crates/bald-wasm-image-sections/src/lib.rs` (the final `export_rows`
/// sort tests `wrapper_ids` but not `synthetic_wrapper_ids`).
#[test]
fn wrapped_init_tls_export_follows_the_global_exports() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = wasm_compile(
        dir,
        "m",
        "__attribute__((import_module(\"env\"), import_name(\"host_ready\"))) int host_ready(void);\n\
         _Thread_local int counter = 1;\n\
         static int ready;\n\
         __attribute__((constructor)) static void init(void) { ready = host_ready(); }\n\
         int bump(void) { return ready + counter++; }\n",
        &["-matomics", "-mbulk-memory"],
    );
    let args: Vec<&OsStr> = [
        "--no-entry",
        "--shared-memory",
        "--import-memory",
        "--max-memory=1114112",
        "--export=__wasm_init_tls",
        "--export=__tls_size",
        "--export=__tls_align",
        "--export=__tls_base",
        "--export=bump",
        "--export=__heap_base",
    ]
    .iter()
    .map(OsStr::new)
    .chain([object.as_os_str()])
    .collect();
    let reference = export_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(
        reference,
        ["__tls_base", "__tls_size", "__tls_align", "__heap_base", "__wasm_init_tls", "bump"],
        "reference export order"
    );
    let bald = export_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "wasm-ld exports the wrapped __wasm_init_tls after every global");
}
