#![cfg(target_os = "linux")]
//! Round-5 audit findings from a configuration matrix of realistic C/C++
//! programs cross-compiled for 32-bit ARM, ppc64le, s390x, aarch64 and riscv64
//! glibc targets, linked by bald's GNU and ld.lld personalities and compared
//! with GNU ld and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// `clang++ --target=<triple> -c` of `source`, written as `name` in `dir`.
fn clangxx_object(dir: &Path, triple: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(
        Command::new("clang++").arg(format!("--target={triple}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang++",
    );
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

/// Severity: rejection. Input: compiler-generated.
///
/// When an LTO (bitcode) input wins a COMDAT group, LLD discards the losing
/// native copy of the group as a whole, including its `SHF_LINK_ORDER`
/// members (`.ARM.exidx.text.<fn>` on 32-bit ARM, `__patchable_function_entries`
/// from `-fpatchable-function-entry`, ...). bald's ld.lld personality marks
/// the group's `.text.<fn>` excluded but still classifies the link-order
/// section and rejects the link ("SHF_LINK_ORDER section
/// .ARM.exidx.text._Z13shared_inlinei refers to excluded section
/// .text._Z13shared_inlinei", `bald-layout-bin-classify::excluded_link_order`).
/// On ARM every C++ inline function emitted out of line carries such an
/// unwind-index member, so any `-flto` C++ program sharing an inline function
/// with a native object or archive member fails: found as every
/// `arm-linux-gnueabihf-g++ -flto -static -fuse-ld=lld` link (libstdc++.a's
/// `eh_alloc.o` group `__concurrence_lock_error::what`) and reduced to
/// `clang++ -flto` here. LLD 23 links it; bald's GNU personality does too.
#[test]
fn lld_lto_winning_comdat_discards_native_link_order_members() {
    if !tools(&["clang++"]) {
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: reference LLD is not available");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let triple = "armv7a-linux-gnueabihf";
    let inline = "inline __attribute__((noinline)) int shared_inline(int x) { return x * 3 + 1; }\n";
    let main = clangxx_object(
        dir.path(),
        triple,
        "main.cpp",
        &format!(
            "{inline}int member_fn(int);\nextern \"C\" int _start(int x) {{ return shared_inline(x) + member_fn(x); }}\n"
        ),
        &["-O2", "-flto"],
    );
    let member = clangxx_object(
        dir.path(),
        triple,
        "member.cpp",
        &format!("{inline}int member_fn(int x) {{ return shared_inline(x + 1); }}\n"),
        &["-O2"],
    );
    let (main, member) = (main.to_str().unwrap(), member.to_str().unwrap());
    let reference_out = Command::new(&reference)
        .current_dir(dir.path())
        .args([main, member, "-o", "reference"])
        .output()
        .expect("run reference LLD");
    assert!(reference_out.status.success(), "LLD 23: {}", String::from_utf8_lossy(&reference_out.stderr));
    let out = bald(dir.path(), "ld.lld", &[main, member, "-o", "bald"]);
    assert!(
        out.status.success(),
        "LLD 23 discards the losing group's .ARM.exidx with its .text; bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Patchable-entry metadata has the same lifetime as ARM unwind metadata.
/// Check both winner directions and lazy native extraction with full/ThinLTO.
#[test]
fn lld_lto_comdat_link_order_metadata_follows_winners_and_archive_extraction() {
    if !tools(&["clang++", "llvm-ar"]) {
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: reference LLD is not available");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let inline = "inline __attribute__((noinline)) int shared_inline(int x) { return x * 3 + 1; }\n";
    for triple in ["armv7a-linux-gnueabihf", "x86_64-linux-gnu"] {
        let patch = if triple.starts_with("x86_64") { "-fpatchable-function-entry=2" } else { "-funwind-tables" };
        for lto in ["-flto=full", "-flto=thin"] {
            let main = clangxx_object(
                dir.path(),
                triple,
                "main.cpp",
                &format!(
                    "{inline}int member_fn(int);\nextern \"C\" int _start(int x) {{ return shared_inline(x) + member_fn(x); }}\n"
                ),
                &["-O2", lto, patch],
            );
            let member = clangxx_object(
                dir.path(),
                triple,
                "member.cpp",
                &format!("{inline}int member_fn(int x) {{ return shared_inline(x + 1); }}\n"),
                &["-O2", patch],
            );
            let archive = dir.path().join("member.a");
            let _ = std::fs::remove_file(&archive);
            run_ok(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&member), "archive member");
            for native in [&member, &archive] {
                for native_first in [false, true] {
                    let inputs = if native_first { [native, &main] } else { [&main, native] };
                    for linker in [&reference, &bald_as(dir.path(), "ld.lld")] {
                        let out = Command::new(linker)
                            .env("BALD_CACHE", "0")
                            .current_dir(dir.path())
                            .args(inputs)
                            .arg("-o")
                            .arg("output")
                            .output()
                            .expect("link mixed LTO/native COMDATs");
                        assert!(
                            out.status.success(),
                            "{} {triple} {lto} {native:?} native_first={native_first}: {}",
                            linker.display(),
                            String::from_utf8_lossy(&out.stderr)
                        );
                    }
                }
            }
        }
    }
}
