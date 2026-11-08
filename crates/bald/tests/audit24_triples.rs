#![cfg(target_os = "linux")]
//! Round-24 audit of target-triple handling after the compiler-spelling
//! repair ("Match compiler target spellings and Android runtime memberships"):
//! runtime-libcall membership for triples clang writes, probed one name per
//! archive member against the pinned LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-ar and the reference `flavor` exist.
fn setup(flavor: Flavor) -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
        if !tool_available(tool) {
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

/// Compiles C `source` for `target` with `-O2 -flto` (plus `flags`) into `dir/name.o`.
fn compile(dir: &Path, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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

fn llvm_ar(dir: &Path, archive: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(archive);
    let status = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).status().unwrap();
    assert!(status.success());
    path
}

/// bald behind a symlink named `personality` in `dir/bin`.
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

fn first_line(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).lines().next().unwrap_or("").to_owned()
}

/// Links `objects` as a static ld.lld executable entered at `entry`, with the
/// reference and with bald, and asserts that bald also succeeds.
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

/// Severity: rejection. Input: compiler-generated (OpenHarmony NDK clang,
/// `--target=arm-linux-ohos` / `armv7-unknown-linux-ohos` with `-flto`; the
/// provider is an AEABI division helper built with the project's LTO flags,
/// as a compiler-rt builtins archive built with LTO is).
///
/// LLVM treats OpenHarmony ARM like Android: `Triple::isTargetAEABI()`
/// includes the `ohos` environment, so LLD 23's runtime-libcall set for
/// `armv7-unknown-linux-ohos` has the `__aeabi_*` helpers (`__aeabi_idiv`,
/// `__aeabi_uldivmod`, `__aeabi_dadd`, ...) and not the generic
/// `__divsi3`/`__adddf3` names, and ld.lld extracts a lazy bitcode
/// `__aeabi_idiv` for the `int` division the code generator lowers to that
/// call. The Android repair (ed19a68a7) added Android profiles only: bald's
/// `profile` sends `-ohos` through the plain `linux-gnu` profile (non-AEABI,
/// glibc names), so it misses all 53 `__aeabi_*` names and adds 47 generic
/// ones (`sincos*` included); the link fails with "undefined symbol:
/// __aeabi_idiv". AArch64/x86-64 OHOS likewise get glibc `sincos`/`*f128`
/// names LLD 23 does not list. Likely
/// `crates/bald-lto-runtime-symbols/src/lib.rs` (`profile`) and
/// `runtime-data/profiles.txt`.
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
