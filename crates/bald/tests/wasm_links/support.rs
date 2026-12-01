//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_wasm_reader::{leb, name, section};
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// Archives `members` into `dir/name`.
pub(crate) fn archive(dir: &Path, name: &str, members: &[PathBuf]) -> PathBuf {
    let path = dir.join(name);
    let output = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    path
}

/// Compiles C `source` for wasm32 with `flags` into `dir/name.o`.
pub(crate) fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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

pub(crate) fn wasm_linker(reference: bool) -> Command {
    if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").args(["-flavor", "wasm"]);
        command
    }
}

pub(crate) fn link(reference: bool, args: &[&str], inputs: &[PathBuf], out: &Path) -> Output {
    wasm_linker(reference).args(args).args(inputs).arg("-o").arg(out).output().unwrap()
}

pub(crate) fn link_both(dir: &Path, args: &[&str], inputs: &[PathBuf]) -> (Vec<u8>, Vec<u8>) {
    let mut modules = Vec::new();
    for (label, reference) in [("ref", true), ("bald", false)] {
        let out_dir = dir.join(label);
        std::fs::create_dir_all(&out_dir).unwrap();
        let output =
            wasm_linker(reference).args(args).args(inputs).arg("-o").arg(out_dir.join("out.wasm")).output().unwrap();
        assert!(output.status.success(), "{label}: {}", String::from_utf8_lossy(&output.stderr));
        modules.push(std::fs::read(out_dir.join("out.wasm")).unwrap());
    }
    let bald = modules.pop().unwrap();
    (modules.pop().unwrap(), bald)
}

pub(crate) fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Vec<u8> {
    wasm_link_output(reference, args, out);
    std::fs::read(out).unwrap()
}

/// A scratch directory, when `tools` and the reference wasm-ld exist.
pub(crate) fn setup_with(tools: &[&str]) -> Option<tempfile::TempDir> {
    for tool in tools {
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

/// A scratch directory, when clang and the reference wasm-ld exist.
pub(crate) fn wasm_setup() -> Option<tempfile::TempDir> {
    setup_with(&["clang"])
}

/// A scratch directory, when clang, llvm-ar and the reference wasm-ld exist.
pub(crate) fn setup_with_ar() -> Option<tempfile::TempDir> {
    setup_with(&["clang", "llvm-ar"])
}

/// The names in one `name` subsection (1: functions, 7: globals), in index
/// order.
pub(crate) fn names(module: &[u8], kind: u8) -> Vec<String> {
    let payload = section(module, 0, "name");
    let mut at = 0;
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == kind {
            let count = leb(&payload, &mut at);
            return (0..count)
                .map(|_| {
                    leb(&payload, &mut at);
                    name(&payload, &mut at)
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// Skips a table type or memory type's limits.
pub(crate) fn limits(bytes: &[u8], at: &mut usize) {
    let flags = bytes[*at];
    *at += 1;
    leb(bytes, at);
    if flags & 1 != 0 {
        leb(bytes, at);
    }
}

/// Compiles C `source` at -O2 for wasm32 with `flags` into `dir/name.o`.
pub(crate) fn wasm_compile_o2(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Compiles C `source` at -O1 for wasm32 with `flags` into `dir/name.o`.
pub(crate) fn wasm_compile_o1(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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

pub(crate) fn wasm_link_output(reference: bool, args: &[&OsStr], out: &Path) -> Output {
    let output = wasm_linker(reference).args(args).arg("-o").arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "{} failed: {}",
        if reference { "wasm-ld" } else { "bald" },
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// The import section as `module.field` strings, in order.
pub(crate) fn imports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 2, "");
    if payload.is_empty() {
        return Vec::new();
    }
    let mut at = 0;
    let count = leb(&payload, &mut at);
    let mut imports = Vec::new();
    for _ in 0..count {
        let module_name = name(&payload, &mut at);
        let field = name(&payload, &mut at);
        let kind = payload[at];
        at += 1;
        match kind {
            0 => {
                leb(&payload, &mut at);
            }
            1 | 2 => {
                if kind == 1 {
                    at += 1;
                }
                let flags = payload[at];
                at += 1;
                leb(&payload, &mut at);
                if flags & 1 != 0 {
                    leb(&payload, &mut at);
                }
            }
            3 => at += 2,
            _ => panic!("unexpected import kind {kind}"),
        }
        imports.push(format!("{module_name}.{field}"));
    }
    imports
}
