#![cfg(target_os = "linux")]
//! A source-local reference keeps a native weak copy after an earlier IR definition wins its name.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(dir.join(name), source).unwrap();
    let output = Command::new("clang")
        .args(["--target=x86_64-apple-macos11", "-O1", "-c"])
        .args(flags)
        .arg(dir.join(name))
        .arg("-o")
        .arg(dir.join(name).with_extension("o"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn local_reference_keeps_a_native_weak_body_preempted_by_ir() {
    if Command::new("clang").arg("--version").output().is_err() || !reference_lld_path(Flavor::Ld64Lld).is_file() {
        eprintln!("skipping: clang or reference ld64.lld missing");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let sdk = dir.join("sdk/usr/lib");
    std::fs::create_dir_all(&sdk).unwrap();
    std::fs::write(sdk.join("libSystem.tbd"), "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n").unwrap();
    compile(dir, "main.c", "int hook(int), api(int); int main(void) { return hook(1) + api(2); }\n", &[]);
    // The nlist entry for _keep_copy is local, and api's relocation names it,
    // rather than the externally resolved/coalesced _hook name.
    compile(
        dir,
        "platform.s",
        ".text\n.globl _hook\n.weak_definition _hook\n_hook:\n_keep_copy:\n movq _platform_value@GOTPCREL(%rip),%rax\n addl (%rax),%edi\n movl %edi,%eax\n retq\n.globl _api\n_api:\n leaq _keep_copy(%rip),%rax\n jmpq *%rax\n.subsections_via_symbols\n",
        &[],
    );
    for mode in ["-flto=full", "-flto=thin"] {
        compile(dir, "hook.c", "__attribute__((weak,noinline)) int hook(int x) { return x + 1; }\n", &[mode]);
        for linker in [reference_lld_path(Flavor::Ld64Lld), bald_executable()] {
            let output = Command::new(linker)
                .env("BALD_CACHE", "0")
                .args(["-arch", "x86_64", "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
                .arg(dir.join("sdk"))
                .arg("-lSystem")
                .args([dir.join("main.o"), dir.join("hook.o"), dir.join("platform.o")])
                .arg("-o")
                .arg(dir.join("out"))
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && error.contains("_platform_value"),
                "{mode}: local native body must remain, got {}: {error}",
                output.status
            );
        }
    }
}
