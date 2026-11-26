//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::bald_executable;
use bald_test_support_macho::lld_pairs::LldPairs;
use bald_test_support_macho::macho::Md;
use bald_test_support_macho::macho::assert_success;
use bald_test_support_macho::macho::llvm_tool;
use bald_test_support_macho::tbd::{Tbd, stub_sdk};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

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
    Tbd::new("/usr/lib/libSystem.B.dylib", "_puts, ___cxa_atexit, dyld_stub_binder")
        .version("1319")
        .write(t.path("sdk/libSystem.tbd"));
    t.path("sdk")
}

/// A libSystem stub with what the inputs here import.
pub(crate) fn system_tbd(t: &Md) -> PathBuf {
    Tbd::new("/usr/lib/libSystem.B.dylib", "dyld_stub_binder, _printf").write(t.path("libSystem.tbd"))
}

/// A stand-in SDK: libSystem and a libobjc stub.
pub(crate) fn objc_sdk(t: &Md) -> PathBuf {
    stub_sdk(
        t.path("sdk"),
        &[
            ("libSystem.tbd", Tbd::new("/usr/lib/libSystem.B.dylib", "_printf, _puts, dyld_stub_binder").version("1")),
            ("libobjc.tbd", Tbd::new("/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache").version("1")),
        ],
    )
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
        Tbd::new(&install, symbols).version("1").write(root.join(format!("usr/lib/lib{name}.tbd")));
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

/// Whether clang and the LLVM tools for Mach-O are here; says so when not.
pub(crate) fn macho_tools() -> bool {
    let ok = bald_test_support_macho::macho::have_tools();
    if !ok {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
    }
    ok
}

pub(crate) fn macos11_pairs() -> LldPairs {
    let t = LldPairs::new();
    t.set_version("11");
    t
}

pub(crate) fn llvm_archive(path: &Path, members: &[&Path]) -> PathBuf {
    let out = llvm_tool("llvm-ar").arg("rcs").arg(path).args(members).output().unwrap();
    assert_success(&out, "llvm-ar");
    path.to_owned()
}
