#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (audit 34, WASMRAND): random C/C++ programs
//! (wasi-libc and freestanding, multi-TU, LTO, archives, C++ COMDATs,
//! dylink.0 modules, shared memory and TLS, exceptions, setjmp/longjmp)
//! linked by bald's wasm-ld personality and by the pinned wasm-ld 23, then
//! run in node.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// Runs `run` (or `_start`) of a freestanding module, printing each
/// `env.print(id, value)` call as `id=value`, then `ret=<value>` or `trap`.
const RUNNER: &str = r#"
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const out = [];
const imports = { env: { print: (id, v) => { out.push(id + '=' + (v >>> 0)); } } };
const inst = new WebAssembly.Instance(mod, imports);
try { out.push('ret=' + inst.exports.run()); } catch (e) { out.push('trap'); }
console.log(out.join(' '));
"#;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, clang++, node and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "clang++", "node"] {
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

/// Compiles `source` (C++ when `name` ends in `.cc`) for wasm32 into `dir/<stem>.o`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let file = dir.join(name);
    std::fs::write(&file, source).unwrap();
    let object = file.with_extension("o");
    let compiler = if name.ends_with(".cc") { "clang++" } else { "clang" };
    let output = Command::new(compiler)
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&file)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links with the reference wasm-ld or bald; `Err` carries the diagnostics.
fn link(reference: bool, args: &[&Path], flags: &[&str], out: &Path) -> Result<(), String> {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let output = command.args(args).args(flags).arg("-o").arg(out).output().unwrap();
    if output.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&output.stderr).into_owned()) }
}

/// What `run` prints in node.
fn run(dir: &Path, module: &Path) -> String {
    let runner = dir.join("run.js");
    std::fs::write(&runner, RUNNER).unwrap();
    let output = Command::new("node").arg(&runner).arg(module).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Severity: build break (category D). Input: compiler-generated (random
/// C++ generator, any `-O` level, `-g`).
///
/// Reference rule: wasm-ld links relocations in DWARF custom sections that
/// point into a discarded COMDAT copy by writing a tombstone; they never make
/// the link fail, with or without `--gc-sections`.
///
/// Repro: two C++ TUs, both built with `-g`, include
/// `inline unsigned ivd = f(3);` (an inline variable with a dynamic
/// initializer, so each TU has a local `__cxx_global_var_init` in the
/// variable's COMDAT, referenced from `.debug_info`). wasm-ld 23 links with
/// `--no-gc-sections` and `run` returns 42. Bald refuses the link with
/// `reference to discarded COMDAT local symbol __cxx_global_var_init`:
/// under `--no-gc-sections` the walk in `crates/bald-wasm-gc-walk/src/lib.rs`
/// queues every custom-section relocation target and then rejects the
/// second TU's discarded local. Every `-g` C++ program with an inline
/// variable, static data member template or similar dynamically
/// initialized COMDAT in two TUs fails to link with `--no-gc-sections`.
#[test]
fn lld_no_gc_sections_debug_reference_to_discarded_comdat_local_links() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let header = "unsigned f(unsigned);\ninline unsigned ivd = f(3);\n";
    let flags = ["-O1", "-g", "-std=c++17"];
    let a = compile(dir, "a.cc", &format!("{header}unsigned get1() {{ return ivd; }}\n"), &flags);
    let b = compile(
        dir,
        "b.cc",
        &format!(
            "{header}unsigned get1();\nunsigned f(unsigned x) {{ return x * 7; }}\n\
             extern \"C\" __attribute__((export_name(\"run\"))) unsigned run() {{ return ivd + get1(); }}\n"
        ),
        &flags,
    );
    let link_flags = ["--no-entry", "--no-gc-sections"];
    let reference = dir.join("ref.wasm");
    link(true, &[&a, &b], &link_flags, &reference).unwrap();
    assert_eq!(run(dir, &reference), "ret=42");
    let output = dir.join("bald.wasm");
    link(false, &[&a, &b], &link_flags, &output).unwrap();
    assert_eq!(run(dir, &output), "ret=42");
}
