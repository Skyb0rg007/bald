//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::run;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// Compiles C `source` (written to `name`) with clang for `target`.
pub(crate) fn cc_pe(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

pub(crate) fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_test_support_base::bald_as(&dir, name)
}

/// Compiles C `source` for `target` with `-O2 -flto` (plus `flags`) into `dir/name.o`.
pub(crate) fn compile(dir: &Path, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O2", "-flto"])
        .args(flags)
        .arg("-c")
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// The names in a DLL's export table, sorted.
pub(crate) fn exports(dll: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-readobj").arg("--coff-exports").arg(dll));
    let mut names: Vec<String> =
        text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
    names.sort();
    names
}

pub(crate) fn first_line(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).lines().next().unwrap_or("").to_owned()
}

pub(crate) fn llvm_ar(dir: &Path, archive: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(archive);
    let status = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).status().unwrap();
    assert!(status.success());
    path
}

/// A scratch directory, when clang, llvm-ar and the reference `flavor` exist.
pub(crate) fn setup(flavor: Flavor) -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
        if !available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(flavor).exists() {
        eprintln!("skipping: reference LLD not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

pub(crate) fn bald_in_bin(dir: &Path, personality: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    bald_test_support_base::bald_as(&bin, personality)
}

fn run_linker(linker: &Path, args: &[&Path], extra: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").env("RUST_BACKTRACE", "0").args(extra).args(args).output().unwrap()
}

pub(crate) fn static_link_matches_reference(dir: &Path, objects: &[&Path], entry: &str, why: &str) {
    let reference_out = dir.join("ref.out");
    let bald_out = dir.join("bald.out");
    let extra = ["-static", "-e", entry, "-o"];
    let reference =
        run_linker(&reference_lld_path(Flavor::LdLld), &[&[reference_out.as_path()][..], objects].concat(), &extra);
    assert!(reference.status.success(), "ld.lld: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = run_linker(&bald_in_bin(dir, "ld.lld"), &[&[bald_out.as_path()][..], objects].concat(), &extra);
    assert!(bald.status.success(), "{why}; bald: {}", first_line(&bald));
}

pub(crate) fn run_program(program: &Path, args: &[&OsStr], out: &Path) -> Output {
    run_command(&mut Command::new(program), args, out)
}

pub(crate) fn run_command(command: &mut Command, args: &[&OsStr], out: &Path) -> Output {
    command.env("BALD_CACHE", "0").env("RUST_BACKTRACE", "0").args(args).arg("-o").arg(out).output().unwrap()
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
