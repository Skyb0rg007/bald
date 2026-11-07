#![cfg(target_os = "linux")]
//! Round-23 audit of the LLVM 23 runtime-libcall catalog repair ("Include
//! LLVM 23 runtime names with pinned target membership"): per-target
//! membership of the lazy bitcode providers bald extracts, probed one name per
//! archive member against the pinned LLD 23 for every target triple spelling
//! clang writes into bitcode.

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

/// Severity: rejection. Input: compiler-generated (`clang --target=arm64-windows`
/// / `--target=arm64-pc-windows-msvc`, the spelling Chromium-style clang-cl
/// builds use; also `arm64-w64-mingw32` through the MinGW ld.lld driver).
///
/// LLVM parses the architecture `arm64` as AArch64, and clang keeps that
/// spelling in the bitcode triple (`arm64-pc-windows-msvc19.33.0`). lld-link
/// 23 links `-flto` objects with that triple as ARM64 COFF. bald's PE LTO input
/// reader maps only the literal arch strings `x86_64`, `aarch64` and `i?86` to
/// a machine and rejects every such object with "unsupported PE LLVM target
/// `arm64-pc-windows-msvc19.33.0`", so no ARM64 Windows LTO build spelled with
/// `arm64` links (the same with `ld.lld -m arm64pe` for `arm64-w64-windows-gnu`).
/// Once accepted, the runtime-libcall catalog
/// (`bald_lto_runtime_symbols::profile`) also needs the `arm64` alias: its
/// `arm*` prefix rule maps `arm64` to the 32-bit ARMv7 profile. Likely
/// `crates/bald-pe-driver-lto/src/lto.rs` (machine match on the triple's first
/// component).
#[test]
fn lld_link_accepts_arm64_spelled_windows_bitcode() {
    let Some(dir) = setup(Flavor::LldLink) else { return };
    let dir = dir.path();
    let main = compile(dir, "arm64-pc-windows-msvc", "main", "int start(int n) { return n * 3; }\n", &[]);
    let link = |linker: &Path, out: &str| {
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .env("RUST_BACKTRACE", "0")
            .args(["/dll", "/noentry", "/nodefaultlib", "/machine:arm64", "/export:start"])
            .arg(&main)
            .arg(format!("/out:{}", dir.join(out).display()))
            .output()
            .unwrap()
    };
    let reference = link(&reference_lld_path(Flavor::LldLink), "ref.dll");
    assert!(reference.status.success(), "lld-link: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = link(&bald_as(dir, "lld-link"), "bald.dll");
    assert!(
        bald.status.success(),
        "lld-link 23 links arm64-pc-windows-msvc bitcode as ARM64; bald: {}",
        first_line(&bald)
    );
}

/// Severity: rejection. Input: compiler-generated (OpenBSD's clang writes its
/// versioned default triple, e.g. `amd64-unknown-openbsd7.5`, into `-flto`
/// bitcode; OpenBSD enables `-fstack-protector-strong` by default and uses
/// LLD as its system linker; the provider is an SSP runtime built with the
/// project's LTO flags).
///
/// LLVM's `Triple` ignores the OS version, so LLD 23's runtime-libcall set for
/// `amd64-unknown-openbsd7.5` is the OpenBSD one: the stack protector uses
/// `__guard_local` and `__stack_smash_handler` (the code generator adds both
/// references; the bitcode symbol table has neither), and ld.lld extracts a
/// lazy bitcode member defining them. bald's catalog
/// (`bald_lto_runtime_symbols::profile`) matches OS components literally, so
/// `openbsd7.5` is not `openbsd` and the triple falls back to the bare-metal
/// `x86_64-unknown-none-elf` profile (which has `__stack_chk_fail`/
/// `__stack_chk_guard` instead). bald never extracts `libssp.a(ssp.o)`, and
/// the generated code fails with "hidden symbol `__guard_local` isn't defined"
/// / "undefined symbol: __stack_smash_handler". The unversioned
/// `x86_64-unknown-openbsd` triple links. Versioned FreeBSD/NetBSD triples
/// happen to share the bare-metal x86-64/AArch64 sets. Likely
/// `crates/bald-lto-runtime-symbols/src/lib.rs` (`profile`).
#[test]
fn versioned_openbsd_triple_extracts_openbsd_stack_protector_providers() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let target = "amd64-unknown-openbsd7.5";
    let main = compile(
        dir,
        target,
        "main",
        "extern void fill(char *, int);\nint start(int n) { char buf[64]; fill(buf, n); return buf[n & 63]; }\n",
        &["-fstack-protector-strong"],
    );
    let fill = compile(
        dir,
        target,
        "fill",
        "void fill(char *p, int n) { for (int i = 0; i < n && i < 64; i++) p[i] = (char)i; }\n",
        &["-fno-lto"],
    );
    let ssp = compile(
        dir,
        target,
        "ssp",
        "long __guard_local __attribute__((section(\".openbsd.randomdata\"))) = 0x5a5a5a5a;\n\
         void __stack_smash_handler(const char *func, int damaged) { for (;;) ; }\n",
        &[],
    );
    let archive = llvm_ar(dir, "libssp.a", &[&ssp]);
    static_link_matches_reference(
        dir,
        &[&main, &fill, &archive],
        "start",
        "ld.lld 23 extracts libssp.a(ssp.o) for the OpenBSD runtime names __guard_local/__stack_smash_handler",
    );
}

/// Severity: rejection. Input: compiler-generated (Android NDK
/// `--target=armv7a-linux-androideabi21 -flto`; the provider is an AEABI
/// division helper built with the project's LTO flags).
///
/// LLVM treats 32-bit ARM Android as an AEABI target, so LLD 23's
/// runtime-libcall set for `armv7-unknown-linux-android21` has the
/// `__aeabi_*` helpers (`__aeabi_idiv`, `__aeabi_uldivmod`, `__aeabi_d2f`,
/// `__aeabi_dadd`, ...) and not the generic `__divsi3`/`__adddf3` names;
/// ld.lld extracts a lazy bitcode `__aeabi_idiv` for an `int` division the
/// code generator lowers to that call (armv7-a has no divide instruction).
/// bald's catalog has no Android profile: `profile` selects
/// `armv7-unknown-linux-gnu` (non-EABI) for every `-android*` environment, so
/// it extracts providers of 44 generic names LLD ignores and misses 54
/// `__aeabi_*` ones; here the link fails with "undefined symbol:
/// __aeabi_idiv". (x86-64/AArch64 Android likewise get the glibc `*f128`
/// names and lack `__safestack_pointer_address`.) Likely
/// `crates/bald-lto-runtime-symbols/src/lib.rs` (`profile`) and
/// `runtime-data/profiles.txt`.
#[test]
fn android_arm_bitcode_extracts_aeabi_runtime_providers() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let target = "armv7a-linux-androideabi21";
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
        "ld.lld 23 extracts libidiv.a(idiv.o) for the Android AEABI runtime name __aeabi_idiv",
    );
}

/// Severity: rejection. Input: compiler-generated (`--target=sparc64-linux-gnu`,
/// the Debian/GCC triple for 64-bit SPARC Linux; the provider is a
/// compiler-rt-style `__multi3` built with the project's LTO flags).
///
/// LLVM parses the architecture `sparc64` as SPARCv9, and clang keeps the
/// spelling in the bitcode triple (`sparc64-unknown-linux-gnu`); LLD 23 uses
/// the SPARCv9 runtime-libcall set (475 names here) and extracts a lazy bitcode
/// `__multi3` for the 128-bit multiply the code generator lowers to that
/// call. bald's catalog (`bald_lto_runtime_symbols::profile`) aliases only a
/// few arch spellings, finds no `sparc64-unknown-linux-gnu` profile, and falls
/// back to `memcpy`/`memmove`/`memset`/`memcmp`, so the member is never
/// extracted and the link fails with "undefined symbol: __multi3"
/// (`--target=sparcv9-linux-gnu` links). The same table sends ELF
/// `arm64-unknown-linux-gnu` through its `arm*` prefix rule to the 32-bit
/// ARMv7 profile (AArch64 names such as the `__aarch64_cas*` outline
/// atomics missing, `__gnu_f2h_ieee` added). Likely `crates/bald-lto-runtime-symbols/src/lib.rs` (`profile`).
#[test]
fn sparc64_spelled_bitcode_extracts_sparcv9_runtime_providers() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let target = "sparc64-linux-gnu";
    let main = compile(dir, target, "main", "__int128 mul(__int128 a, __int128 b) { return a * b; }\n", &[]);
    let multi3 = compile(
        dir,
        target,
        "multi3",
        "__int128 __multi3(__int128 a, __int128 b) { unsigned long long al = a, bl = b; return (__int128)(al * bl); }\n",
        &[],
    );
    let archive = llvm_ar(dir, "libbuiltins.a", &[&multi3]);
    static_link_matches_reference(
        dir,
        &[&main, &archive],
        "mul",
        "ld.lld 23 extracts libbuiltins.a(multi3.o) for the SPARCv9 runtime name __multi3",
    );
}
