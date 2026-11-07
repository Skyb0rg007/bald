#![cfg(target_os = "linux")]
//! Round-22 audit of the runtime-libcall extraction repairs ("Resolve native
//! LLD runtime archive providers one libcall at a time", "Match Wasm libcall
//! order and replay selected runtime IR before codegen"), compared with the
//! pinned LLD 23.

use std::ffi::OsStr;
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

/// Compiles C `source` with clang `flags` into `dir/name.o`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang").args(flags).arg("-c").arg(&c).arg("-o").arg(&object).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn llvm_ar(dir: &Path, archive: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(archive);
    let status = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).status().unwrap();
    assert!(status.success());
    path
}

fn run(command: &mut Command, args: &[&OsStr], out: &Path) -> Output {
    command.env("BALD_CACHE", "0").env("RUST_BACKTRACE", "0").args(args).arg("-o").arg(out).output().unwrap()
}

/// The ld.lld personality: bald behind an `ld.lld` symlink in `dir/bin`.
fn bald_ld_lld(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    link
}

/// Severity: rejection. Input: compiler-generated (round-22 probe of the
/// runtime-libcall name set behind the repair "Resolve native LLD runtime
/// archive providers one libcall at a time": one lazy bitcode member per
/// LLVM 23 `RuntimeLibcalls` name that bald's pinned candidate table lacks).
///
/// ld.lld 23 extracts, before LTO, a lazy bitcode member for every name in
/// LLVM 23's runtime-libcall set (`lto::LTO::getRuntimeLibcallSymbols`),
/// because code generation may reference those names although no bitcode
/// symbol table spells them. LLVM 23's set includes
/// `__safestack_unsafe_stack_ptr` (the SafeStack pass, which runs in code
/// generation, adds the reference) on x86, AArch64, ARM, RISC-V and s390x, and
/// `__aeabi_uread4`/`__aeabi_uread8`/`__aeabi_uwrite4`/`__aeabi_uwrite8` on
/// ARM. With an x86-64 `-flto -fsanitize=safe-stack` `main.o` and a SafeStack
/// runtime built with the project's LTO flags (`libsafestack.a(rt.o)`, a
/// bitcode TLS definition of `__safestack_unsafe_stack_ptr`),
/// `ld.lld -pie -e run main.o use.o libsafestack.a` links with the reference.
/// bald's runtime-name table (`runtime-data/candidates.txt`, expanded from
/// LLVM 22's `RuntimeLibcalls.td`) lacks those names, so it never extracts
/// the member, and the generated reference fails with "undefined symbol:
/// __safestack_unsafe_stack_ptr" (with `-shared` the output silently imports
/// it instead of defining it; on ARM the four `__aeabi_u*` providers are
/// likewise left out; lld-link 23 also loads a bitcode
/// `__safestack_unsafe_stack_ptr` member for x86-64/AArch64 MSVC and MinGW
/// targets and bald does not). Likely `crates/bald-lto-runtime-symbols`
/// (`runtime-data/candidates.txt`, `membership.txt`).
#[test]
fn lld_extracts_bitcode_providers_of_llvm_23_only_runtime_names() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let flags = ["--target=x86_64-linux-gnu", "-O2", "-fPIC", "-flto"];
    let main = compile(
        dir,
        "main",
        "extern void use(char *);\nint run(int n) { char buf[64]; use(buf); return buf[n & 63]; }\n",
        &[&flags[..], &["-fsanitize=safe-stack"]].concat(),
    );
    let use_object = compile(dir, "use", "void use(char *p) { p[0] = 1; }\n", &flags[..3]);
    let runtime = compile(
        dir,
        "rt",
        "__attribute__((tls_model(\"initial-exec\"))) __thread void *__safestack_unsafe_stack_ptr = 0;\n",
        &flags,
    );
    let archive = llvm_ar(dir, "libsafestack.a", &[&runtime]);
    let args = [
        OsStr::new("-pie"),
        OsStr::new("-e"),
        OsStr::new("run"),
        main.as_os_str(),
        use_object.as_os_str(),
        archive.as_os_str(),
    ];
    let reference = run(&mut Command::new(reference_lld_path(Flavor::LdLld)), &args, &dir.join("ref.out"));
    assert!(reference.status.success(), "ld.lld: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = run(&mut Command::new(bald_ld_lld(dir)), &args, &dir.join("bald.out"));
    assert!(
        bald.status.success(),
        "ld.lld 23 extracts libsafestack.a(rt.o) for the runtime name __safestack_unsafe_stack_ptr; bald: {}",
        String::from_utf8_lossy(&bald.stderr).lines().next().unwrap_or("")
    );
}
