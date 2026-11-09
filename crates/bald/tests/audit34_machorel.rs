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
