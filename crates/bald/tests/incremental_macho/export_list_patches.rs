#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::lld_pairs::{Image, LldPairs};
use bald_test_support_macho::macho::have_tools;
use std::path::{Path, PathBuf};
use std::process::Output;

/// An incremental macOS 11 dylib link of `inputs` into `out`, cached in the
/// scratch directory.
fn incremental(t: &LldPairs, arch: &str, out: &Path, inputs: &[&Path], flags: &[&str]) -> Output {
    std::process::Command::new(bald_executable())
        .args(["--no-fork", "--threads=1", "-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-dylib"])
        .arg("-o")
        .arg(out)
        .args(flags)
        .args(inputs)
        .env("BALD_CACHE", t.path("cache"))
        .output()
        .unwrap()
}

fn incremental_ok(t: &LldPairs, arch: &str, out: &Path, inputs: &[&Path], flags: &[&str]) -> String {
    let output = incremental(t, arch, out, inputs, flags);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{arch} {flags:?}:\n{stderr}");
    stderr
}

/// Assemble `source` into `<arch>-<name>.o`, the same object each time.
fn edit(t: &LldPairs, arch: &str, name: &str, source: &str) -> PathBuf {
    t.md.compile(&["clang", "-target", &format!("{arch}-apple-macos11")], &format!("{arch}-{name}.s"), source, &[])
}

/// A changed object's new public names obey the same export roots during a
/// localized patch as during the initial full link.
#[test]
fn patched_public_names_obey_the_export_list() {
    if !have_tools() {
        return;
    }
    let t = LldPairs::new();
    let flags = ["--incremental", "--stats", "-adhoc_codesign", "-dead_strip", "-exported_symbol", "_api*"];
    for arch in ["arm64", "x86_64"] {
        let out = t.path(&format!("incremental-{arch}.dylib"));
        let padding = t.asm(arch, ".text\n.globl _api_padding\n_api_padding:.space 65536\n.subsections_via_symbols\n");
        let compile = |source| edit(&t, arch, "edit", source);
        let obj = compile(".text\n.globl _api\n_api:ret\n.subsections_via_symbols\n");
        incremental_ok(&t, arch, &out, &[&padding, &obj], &flags);
        compile(".text\n.globl _api,_api_new,_hidden\n_api:ret\n_api_new:ret\n_hidden:ret\n.subsections_via_symbols\n");
        let log = incremental_ok(&t, arch, &out, &[&padding, &obj], &flags);
        let image = Image::read(&out);
        assert!(image.has("_api_new") && !image.has("_hidden"), "{arch}");
        assert!(log.contains("patch-link:"), "{arch}: {log}");
    }
}

/// A staged failure may restore the previous valid output (Darwin needs
/// fresh inodes); in-place reuse may remove it instead.
#[test]
fn a_patch_dropping_an_explicit_export_fails_without_publishing_changed_bytes() {
    if !have_tools() {
        return;
    }
    let t = LldPairs::new();
    let flags = ["--incremental", "-exported_symbol", "_api"];
    for arch in ["arm64", "x86_64"] {
        let out = t.path(&format!("required-{arch}.dylib"));
        let padding = t.asm(arch, ".text\n.globl _padding\n_padding:.space 65536\n");
        let compile = |source| edit(&t, arch, "edit-export", source);
        let obj = compile(".text\n.globl _api\n_api:ret\n");
        incremental_ok(&t, arch, &out, &[&padding, &obj], &flags);
        let previous = std::fs::read(&out).unwrap();
        compile(".text\n.globl _other\n_other:ret\n");
        let output = incremental(&t, arch, &out, &[&padding, &obj], &flags);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains("_api"), "{arch}:\n{stderr}");
        if out.exists() {
            assert!(std::fs::read(&out).unwrap() == previous, "{arch}: a failed link published changed bytes");
        }
    }
}
