//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::Md;
use bald_test_support_macho::macho::assert_success;
use bald_test_support_macho::macho::llvm_tool;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

pub(crate) fn run_linker(program: &Path, bald: bool, args: &[&str], out: &Path, inputs: &[&Path]) -> Output {
    let mut command = Command::new(program);
    if bald {
        command.env("BALD_CACHE", "0");
    }
    command.args(args).arg("-o").arg(out).args(inputs).output().unwrap()
}

/// Assemble `source` for `triple` with llvm-mc.
pub(crate) fn assemble(t: &Md, triple: &str, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("llvm-mc")
        .args([&format!("-triple={triple}"), "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path)
        .output()
        .unwrap();
    assert_success(&out, "llvm-mc");
    object
}

/// The dyld-info binding lines (`llvm-objdump --bind` for classic opcodes,
/// `--dyld-info` for chained fixups) that name `symbol` in `image`.
pub(crate) fn binds_of(image: &Path, symbol: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for flags in [&["--macho", "--bind"][..], &["--macho", "--dyld-info"][..]] {
        let out = llvm_tool("llvm-objdump").args(flags).arg(image).output().unwrap();
        if !out.status.success() {
            continue;
        }
        lines.extend(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| l.split_whitespace().any(|w| w == symbol))
                .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")),
        );
    }
    lines
}

pub(crate) fn link(t: &Md, out: &str, arch: &str, inputs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
    let sdk = write_system_stub(t);
    let path = t.path(out);
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "13", "13", "-o"])
        .arg(&path)
        .args(inputs)
        .args(extra)
        .arg("-lSystem")
        .arg("-L")
        .arg(&sdk)
        .output()
        .unwrap();
    (path, output)
}

pub(crate) fn target(arch: &str) -> String {
    format!("{arch}-apple-macos13")
}

/// A libSystem stub exporting the few C library names these tests import.
pub(crate) fn write_system_stub(t: &Md) -> PathBuf {
    let dir = t.path("sdk");
    std::fs::create_dir_all(&dir).unwrap();
    let targets = "arm64-macos, x86_64-macos";
    std::fs::write(
        dir.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\n\
             install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
             exports:\n  - targets: [ {targets} ]\n    symbols: [ _puts, ___cxa_atexit, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    dir
}

/// A libSystem stub with what the inputs here import.
pub(crate) fn system_tbd(t: &Md) -> PathBuf {
    let system = t.path("libSystem.tbd");
    std::fs::write(
        &system,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ dyld_stub_binder, _printf ]\n...\n"
        ),
    )
    .unwrap();
    system
}

/// A stand-in SDK: libSystem and a libobjc stub.
pub(crate) fn objc_sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    let stub = |file: &str, install: &str, symbols: &str| {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    };
    stub("libSystem.tbd", "/usr/lib/libSystem.B.dylib", "_printf, _puts, dyld_stub_binder");
    stub("libobjc.tbd", "/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache");
    root
}

/// A stand-in SDK root with libSystem and the text stubs in `stubs`
/// (`(library name, exported symbols)`), installed as `/usr/lib/lib<name>`.
pub(crate) fn sdk_with_stubs(t: &Md, stubs: &[(&str, &str)]) -> PathBuf {
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    let system = [("System", "dyld_stub_binder, __tlv_bootstrap")];
    for (name, symbols) in system.iter().chain(stubs) {
        let install = if *name == "System" {
            "/usr/lib/libSystem.B.dylib".to_owned()
        } else {
            format!("/usr/lib/lib{name}.dylib")
        };
        std::fs::write(
            root.join(format!("usr/lib/lib{name}.tbd")),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

/// Run `linker` as ld64 for `arch` against `root`, writing `out`.
pub(crate) fn ld64(linker: &Path, arch: &str, root: &Path, out: &Path, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(args)
        .output()
        .unwrap()
}
