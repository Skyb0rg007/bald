#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 34, MACHOREL): `-r` output and the
//! remaining ld64 options, compared with the pinned ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};

/// A libSystem stub exporting `_puts` for every target the tests use.
fn system_stub(t: &Md) -> PathBuf {
    let targets = "[ arm64-macos, x86_64-macos, arm64-ios, arm64-ios-simulator ]";
    let path = t.path("libSystem.tbd");
    std::fs::write(
        &path,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _puts ]\n...\n"
        ),
    )
    .unwrap();
    path
}

/// Assemble `source` for `triple` with llvm-mc.
fn assemble(t: &Md, triple: &str, name: &str, source: &str) -> PathBuf {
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

fn link(program: &Path, arch: &str, platform: &str, inputs: &[&Path], out: &Path) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", platform, "15.0", "15.0", "-o"])
        .arg(out)
        .args(inputs)
        .output()
        .unwrap()
}

fn signed(image: &Path) -> bool {
    objdump(&["--macho", "--private-headers"], image).contains("LC_CODE_SIGNATURE")
}

/// Severity: wrong-output (an unrequested code signature). Input: any.
///
/// ld64 and ld64.lld 23 ad-hoc sign an image by default only when it is
/// arm64/arm64e for macOS or a simulator (LLD's
/// `shouldAdhocSignByDefault`; ld64: "the default for Apple Silicon
/// binaries"). x86_64 macOS and arm64 iOS-device images stay unsigned
/// unless `-adhoc_codesign` is given. bald signs every image unless
/// `-no_adhoc_codesign` is passed, so an x86_64 macOS executable and an
/// arm64 iOS executable both gain an LC_CODE_SIGNATURE (and a signature
/// blob) that ld64.lld does not write. Repro: link `_main: ret` with
/// `-arch x86_64 -platform_version macos 15 15` or
/// `-arch arm64 -platform_version ios 15 15`. Offending code:
/// `crates/bald-args-macho/src/lib.rs` (`no_adhoc_codesign` defaults to
/// false) / `crates/bald-macho-driver/src/lib.rs` (`no_code_signature:
/// macho_args.no_adhoc_codesign`, with no architecture/platform default).
#[test]
fn adhoc_signature_default_follows_architecture_and_platform() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let mut failures = Vec::new();
    for (arch, platform, triple) in [
        ("x86_64", "macos", "x86_64-apple-macos15"),
        ("arm64", "ios", "arm64-apple-ios15"),
        ("arm64", "macos", "arm64-apple-macos15"),
        ("arm64", "ios-simulator", "arm64-apple-ios15-simulator"),
    ] {
        let object = assemble(&t, triple, &format!("main_{arch}_{platform}.s"), "\t.globl _main\n_main:\n\tret\n");
        let reference = t.path(&format!("ref_{arch}_{platform}"));
        let ours = t.path(&format!("bald_{arch}_{platform}"));
        let inputs = [object.as_path(), stub.as_path()];
        assert_success(&link(&reference_lld_path(Flavor::Ld64Lld), arch, platform, &inputs, &reference), "ld64.lld");
        assert_success(&link(&bald_executable(), arch, platform, &inputs, &ours), "bald");
        if signed(&reference) != signed(&ours) {
            failures.push(format!(
                "{arch} {platform}: ld64.lld signed={}, bald signed={}",
                signed(&reference),
                signed(&ours)
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: missing-diagnostic (low). Input: compiler-generated (an object
/// built with a newer deployment target than the link's).
///
/// ld64.lld 23 warns "<obj> has version 14.2.0, which is newer than target
/// minimum of 13" for an object file whose LC_BUILD_VERSION `minos` exceeds
/// the `-platform_version` minimum (`checkCompatibility` in LLD's
/// InputFiles.cpp); ld64 warns "object file was built for newer macOS
/// version". The image may use APIs the declared deployment target lacks.
/// bald links silently. Repro: `llvm-mc -triple=arm64-apple-macos14.2` an
/// object and link it with `-platform_version macos 13.0 13.0`. Offending
/// code: `crates/bald-macho-input/src/lib.rs` `validate_platform` (called
/// from `crates/bald-macho-driver-load/src/lib.rs`) compares only the
/// platform and never reads the object's minimum version.
#[test]
fn newer_object_deployment_target_warns() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let stub = system_stub(&t);
    let object = assemble(&t, "arm64-apple-macos16.2", "newer.s", "\t.globl _main\n_main:\n\tret\n");
    let inputs = [object.as_path(), stub.as_path()];
    let reference = link(&reference_lld_path(Flavor::Ld64Lld), "arm64", "macos", &inputs, &t.path("ref"));
    assert_success(&reference, "ld64.lld");
    let reference_stderr = String::from_utf8_lossy(&reference.stderr);
    assert!(reference_stderr.contains("newer than target minimum"), "{reference_stderr}");
    let ours = link(&bald_executable(), "arm64", "macos", &inputs, &t.path("bald"));
    assert_success(&ours, "bald");
    let stderr = String::from_utf8_lossy(&ours.stderr);
    assert!(stderr.contains("newer"), "bald gave no deployment-target warning: {stderr:?}");
}

/// Severity: wrong-output (a requested side output is silently missing).
/// Input: any.
///
/// ld64 writes `-dependency_info` for every output kind, a partial link
/// included (Xcode's single-object prelink and other build systems read it
/// to track the inputs of the `-r` step); bald's final links write it too.
/// With `-r`, bald returns from the partial-link branch before the
/// dependency file is written, so `bald -r a.o -dependency_info dep -o
/// r.o` succeeds without creating `dep` and without a warning. Offending
/// code: `crates/bald-macho-driver/src/lib.rs` (the `if relocatable`
/// branch returns before `bald_macho_dependency_info::write`).
#[test]
fn partial_link_writes_dependency_info() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let object = assemble(&t, "arm64-apple-macos13", "part.s", "\t.globl _f\n_f:\n\tret\n");
    let dependency_info = t.path("dep.info");
    let output = t.path("partial.o");
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-r", "-dependency_info"])
        .arg(&dependency_info)
        .arg(&object)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_success(&out, "bald -r");
    assert!(output.exists(), "bald -r wrote no object");
    let bytes = std::fs::read(&dependency_info).unwrap_or_else(|error| {
        panic!("bald -r did not write -dependency_info {}: {error}", dependency_info.display())
    });
    let records: Vec<(u8, String)> = bytes
        .split(|&byte| byte == 0)
        .filter(|record| !record.is_empty())
        .map(|record| (record[0], String::from_utf8_lossy(&record[1..]).into_owned()))
        .collect();
    assert!(
        records.iter().any(|(opcode, path)| *opcode == 0x10 && path.ends_with("part.o")),
        "no input record for part.o: {records:?}"
    );
    assert!(
        records.iter().any(|(opcode, path)| *opcode == 0x40 && path.ends_with("partial.o")),
        "no output record for partial.o: {records:?}"
    );
}
