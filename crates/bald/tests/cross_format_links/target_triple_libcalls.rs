#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::support::{compile, first_line, llvm_ar, setup};
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn bald_as(dir: &Path, personality: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(personality);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(linker: &Path, args: &[&Path], extra: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").env("RUST_BACKTRACE", "0").args(extra).args(args).output().unwrap()
}

fn static_link_matches_reference(dir: &Path, objects: &[&Path], entry: &str, why: &str) {
    let reference_out = dir.join("ref.out");
    let bald_out = dir.join("bald.out");
    let extra = ["-static", "-e", entry, "-o"];
    let reference =
        run(&reference_lld_path(Flavor::LdLld), &[&[reference_out.as_path()][..], objects].concat(), &extra);
    assert!(reference.status.success(), "ld.lld: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = run(&bald_as(dir, "ld.lld"), &[&[bald_out.as_path()][..], objects].concat(), &extra);
    assert!(bald.status.success(), "{why}; bald: {}", first_line(&bald));
}

/// LLVM treats OpenHarmony ARM like Android: `Triple::isTargetAEABI()` includes
/// the `ohos` environment, so LLD 23's runtime-libcall set for
/// `armv7-unknown-linux-ohos` has the `__aeabi_*` helpers (`__aeabi_idiv`,
/// `__aeabi_uldivmod`, `__aeabi_dadd`, ...) and not the generic
/// `__divsi3`/`__adddf3` names, and ld.lld extracts a lazy bitcode
/// `__aeabi_idiv` for the `int` division the code generator lowers to that
/// call. AArch64/x86-64 OHOS likewise get glibc `sincos`/`*f128` names LLD 23
/// does not list.
#[test]
fn ohos_arm_bitcode_extracts_aeabi_runtime_providers() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let target = "armv7-unknown-linux-ohos";
    let main = compile(dir, target, "main", "int quot(int a, int b) { return a / b; }\n", &["-fPIC"]);
    let idiv = compile(
        dir,
        target,
        "idiv",
        "int __aeabi_idiv(int a, int b) {\n\
         \x20 int q = 0, s = (a < 0) != (b < 0);\n\
         \x20 unsigned ua = a < 0 ? -a : a, ub = b < 0 ? -b : b;\n\
         \x20 while (ua >= ub) { ua -= ub; q++; }\n\
         \x20 return s ? -q : q;\n}\n",
        &["-fPIC"],
    );
    let archive = llvm_ar(dir, "libidiv.a", &[&idiv]);
    static_link_matches_reference(
        dir,
        &[&main, &archive],
        "quot",
        "ld.lld 23 extracts libidiv.a(idiv.o) for the OHOS AEABI runtime name __aeabi_idiv",
    );
}
