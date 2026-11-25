#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 20): wasm-ld personality features
//! beyond resolution and LTO (shared libraries and `dylink.0`, PIE, threads
//! and TLS, exception handling, tables, memory layout options, metadata,
//! wasm64), compared with the pinned LLD 23 wasm-ld and run under Node with
//! a small `dylink.0` loader written for this audit.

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

fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Output {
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

/// The `module.field flags` rows of the `dylink.0` import-info subsection
/// (`WASM_DYLINK_IMPORT_INFO`, 4), which loaders such as Emscripten's read
/// to learn which imports may stay unresolved.
fn dylink_import_info(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut rows = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 0 && wasm_name(&bytes, &mut at) == "dylink.0" {
            while at < end {
                let kind = bytes[at];
                at += 1;
                let length = leb(&bytes, &mut at) as usize;
                let next = at + length;
                if kind == 4 {
                    for _ in 0..leb(&bytes, &mut at) {
                        let module = wasm_name(&bytes, &mut at);
                        let field = wasm_name(&bytes, &mut at);
                        let flags = leb(&bytes, &mut at);
                        rows.push(format!("{module}.{field} {flags:#x}"));
                    }
                }
                at = next;
            }
        }
        at = end;
    }
    rows
}

/// Severity: wrong-output. Input: compiler-generated (PIC fuzzing of a PIE
/// main module linked against its side modules, Emscripten MAIN_MODULE
/// style).
///
/// wasm-ld 23 lists an import in the `dylink.0` import-info subsection
/// (weak binding) only while the symbol is still undefined after
/// resolution. A weak reference (`__attribute__((weak)) extern int wd;`,
/// `... int wf(void);`) that a shared library on the link line defines
/// resolves to that library's definition, so the reference's PIE has no
/// import info at all; without the library it lists `env.wd` and `env.wf`.
/// Bald writes the weak import info for both symbols in either case: it
/// looks at the object's own undefined weak symbol and ignores that a
/// shared-library input defined it. Emscripten's loader reads this
/// subsection into `weakImports` and then treats `GOT.mem.wd` and `env.wf`
/// as optional, so a side module that stops providing them is silently
/// accepted (address 0 / null) instead of failing with "undefined symbol".
/// Likely `crates/bald-wasm-image-prefix/src/lib.rs` (weak import info).
#[test]
fn weak_reference_defined_by_a_shared_library_input_has_no_weak_import_info() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let pic = ["-fPIC", "-fvisibility=default"];
    let lib = wasm_compile(dir, "lib", "int wd = 5;\nint wf(void) { return 6; }\n", &pic);
    let main = wasm_compile(
        dir,
        "main",
        "extern void puti(int);\n__attribute__((weak)) extern int wd;\n\
         __attribute__((weak)) extern int wf(void);\n\
         int main(void) { if (&wd) puti(wd); if (wf) puti(wf()); return 0; }\n",
        &pic,
    );
    let library = dir.join("libside.wasm");
    wasm_link(true, &[OsStr::new("-shared"), lib.as_os_str()], &library);
    let pie_args = |with_library: bool| {
        let mut args: Vec<&OsStr> = ["-pie", "--experimental-pic", "--import-memory", "--no-entry"]
            .into_iter()
            .chain(["--export=main", "--export-dynamic", "--unresolved-symbols=import-dynamic"])
            .map(OsStr::new)
            .collect();
        args.push(main.as_os_str());
        if with_library {
            args.push(library.as_os_str());
        }
        args
    };
    for with_library in [false, true] {
        let reference = dir.join(format!("ref-{with_library}.wasm"));
        let bald = dir.join(format!("bald-{with_library}.wasm"));
        wasm_link(true, &pie_args(with_library), &reference);
        wasm_link(false, &pie_args(with_library), &bald);
        assert_eq!(
            dylink_import_info(&bald),
            dylink_import_info(&reference),
            "dylink.0 weak import info, side module on the link line: {with_library}"
        );
    }
}
