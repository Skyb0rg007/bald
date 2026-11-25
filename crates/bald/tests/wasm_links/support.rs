//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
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

/// The function names of the `name` section, by function index.
pub(crate) fn function_names(module: &[u8]) -> Vec<(u64, String)> {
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

pub(crate) fn leb(bytes: &[u8], at: &mut usize) -> u64 {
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

pub(crate) fn link(reference: bool, args: &[&str], inputs: &[PathBuf], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).args(inputs).arg("-o").arg(out).output().unwrap()
}

pub(crate) fn link_both(dir: &Path, args: &[&str], inputs: &[PathBuf]) -> (Vec<u8>, Vec<u8>) {
    let mut modules = Vec::new();
    for (label, reference) in [("ref", true), ("bald", false)] {
        let out_dir = dir.join(label);
        std::fs::create_dir_all(&out_dir).unwrap();
        let mut command = if reference {
            Command::new(reference_lld_path(Flavor::WasmLd))
        } else {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "0").arg("--wasm");
            command
        };
        let output = command.args(args).args(inputs).arg("-o").arg(out_dir.join("out.wasm")).output().unwrap();
        assert!(output.status.success(), "{label}: {}", String::from_utf8_lossy(&output.stderr));
        modules.push(std::fs::read(out_dir.join("out.wasm")).unwrap());
    }
    let bald = modules.pop().unwrap();
    (modules.pop().unwrap(), bald)
}

pub(crate) fn name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The payload of each section, with custom sections keyed by name.
pub(crate) fn sections(module: &[u8]) -> Vec<(u8, String, &[u8])> {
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

/// A scratch directory, when clang and the reference wasm-ld exist.
pub(crate) fn setup() -> Option<tempfile::TempDir> {
    if !available("clang") {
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
pub(crate) fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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

pub(crate) fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Vec<u8> {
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

pub(crate) fn wasm_name(bytes: &[u8], at: &mut usize) -> String {
    let len = leb(bytes, at) as usize;
    let name = String::from_utf8_lossy(&bytes[*at..*at + len]).into_owned();
    *at += len;
    name
}

/// A scratch directory, when clang and the reference wasm-ld exist.
pub(crate) fn wasm_setup() -> Option<tempfile::TempDir> {
    if !available("clang") {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// A scratch directory, when clang, llvm-ar and the reference wasm-ld exist.
pub(crate) fn setup_with_ar() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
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

/// The payload of the first section with this `id` (and, for custom
/// sections, this name).
pub(crate) fn section(module: &[u8], id: u8, custom: &str) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let section_id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut start = at;
        if section_id == id && (id != 0 || name(module, &mut start) == custom) {
            return module[start..end].to_vec();
        }
        at = end;
    }
    Vec::new()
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
