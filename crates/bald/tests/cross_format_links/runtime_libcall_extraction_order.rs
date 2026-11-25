#![cfg(target_os = "linux")]
//! Round-21 audit of the non-ELF repairs: WebAssembly runtime-libcall
//! extraction order ("Preserve WebAssembly runtime extraction order and
//! resolved exports", "skip unused Wasm libcall queries") and the Mach-O
//! export-list literal roots, compared with the pinned LLD 23.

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

/// Compiles C `source` at -O2 with `-flto -fno-builtin` for `target` into
/// `dir/name.o`.
fn lto_compile(dir: &Path, target: &str, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O2", "-flto", "-fno-builtin", "-c"])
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

fn run(command: &mut Command, args: &[&OsStr], out: &Path) -> Output {
    command.env("BALD_CACHE", "0").env("RUST_BACKTRACE", "0").args(args).arg("-o").arg(out).output().unwrap()
}

/// Severity: rejection. Input: compiler-generated (round-21 runtime-libcall
/// order matrix: 20 libcall names, every ordered pair, a member defining
/// both names behind an earlier archive defining the second; 132 of 380
/// pairs diverge).
///
/// Before LTO, wasm-ld 23 visits LLVM 23's runtime-libcall names in the
/// order `lto::LTO::getRuntimeLibcallSymbols` returns them, which is sorted
/// by name (`__addtf3`, `__ashlti3`, `__divti3`, ..., `fmod`, `fmodf`,
/// `memcpy`, `memmove`, `memset`, `powf`, `sinf`), and extracts the lazy
/// bitcode member that defines each name while it is still lazy. With an
/// LTO `main.o` that uses neither function, an LTO `libfastmath.a(fastfmodf.o)`
/// defining a faster `fmodf`, and an LTO `libsoftmath.a(fmod.o)` defining
/// `fmod` plus `fmodf` as a wrapper of it, `main.o libfastmath.a
/// libsoftmath.a` links with the reference: `fmod` comes first and extracts
/// `fmod.o`, which already defines `fmodf`. bald visits the names in LLVM
/// 18's `RTLIB` enum order (`fmodf` before `fmod`, the 128-bit integer
/// helpers before `__addtf3`, names LLVM 18 lacks such as `__extendhfsf2`
/// last), so it first extracts `fastfmodf.o` for `fmodf`, then `fmod.o` for
/// `fmod`, and fails with "duplicate LTO symbol fmodf". With a weak
/// `fmodf` in the fast member it links but keeps a member the reference
/// never loads (its constructors run). Likewise, with an LTO-built
/// builtins archive (`divti3.o`, `multf3.o`, `multi3.o` members) the
/// members load, and their constructors run, in a different order
/// (reference: `__divti3`, then the `tf` helpers, then `__multi3`; bald:
/// `__multi3` first). The repair kept the compiler's
/// (libLTO 18) sequence only. Likely
/// `crates/bald-lto-runtime-symbols/src/lib.rs` (`runtime_names_ordered`)
/// and `crates/bald-wasm-archive-lto/src/lib.rs`.
#[test]
fn wasm_runtime_libcall_providers_follow_llvm_23_libcall_order() {
    let Some(dir) = setup(Flavor::WasmLd) else { return };
    let dir = dir.path();
    let target = "wasm32-unknown-unknown";
    let main = lto_compile(dir, target, "main", "double run(double x) { return x * 2; }\n");
    let fmod = lto_compile(
        dir,
        target,
        "fmod",
        "double fmod(double x, double y) { return x - (long long)(x / y) * y; }\n\
         float fmodf(float x, float y) { return (float)fmod(x, y); }\n",
    );
    let fast =
        lto_compile(dir, target, "fastfmodf", "float fmodf(float x, float y) { return x - (int)(x / y) * y; }\n");
    let libfast = llvm_ar(dir, "libfastmath.a", &[&fast]);
    let libsoft = llvm_ar(dir, "libsoftmath.a", &[&fmod]);
    let args = [
        OsStr::new("--no-entry"),
        OsStr::new("--export=run"),
        main.as_os_str(),
        libfast.as_os_str(),
        libsoft.as_os_str(),
    ];
    let reference = run(&mut Command::new(reference_lld_path(Flavor::WasmLd)), &args, &dir.join("ref.wasm"));
    assert!(reference.status.success(), "wasm-ld: {}", String::from_utf8_lossy(&reference.stderr));
    let mut command = Command::new(bald_executable());
    command.arg("--wasm");
    let bald = run(&mut command, &args, &dir.join("bald.wasm"));
    assert!(
        bald.status.success(),
        "wasm-ld 23 links (fmod is visited before fmodf and its member defines both); bald: {}",
        String::from_utf8_lossy(&bald.stderr).lines().next().unwrap_or("")
    );
}

/// Severity: rejection. Input: compiler-generated (round-21 sweep of the
/// round-19 wasm repair "Preserve WebAssembly runtime extraction order" over
/// the other LLD personalities).
///
/// ld.lld 23, like wasm-ld, walks the runtime-libcall names before LTO one
/// at a time (`handleLibcall`) and extracts a lazy bitcode member for a name
/// only while that name is still lazy; a member extracted for an earlier
/// libcall defines its other libcalls, so later names pull nothing more.
/// With an x86-64 LTO `main.o`, `libfast.a` holding a bitcode `memset` and
/// `libc.a` holding a bitcode `string.o` that defines `memcpy` and `memset`,
/// `ld.lld -shared main.o libfast.a libc.a` links with the reference
/// (`memcpy` extracts `string.o`, and `memset` is then defined). bald's
/// ld.lld personality still collects every libcall whose first provider is
/// lazy bitcode and extracts them together, pulling `libfast.a(fastset.o)`
/// as well, and fails with "duplicate symbol: memset". The wasm form
/// (`audit19_wasm::runtime_libcall_providers_are_extracted_one_libcall_at_a_time`)
/// was repaired in `crates/bald-wasm-archive-lto` only; the ELF runtime
/// selection (likely `crates/bald-link-lto`) is unchanged.
#[test]
fn lld_runtime_libcall_providers_are_extracted_one_libcall_at_a_time() {
    let Some(dir) = setup(Flavor::LdLld) else { return };
    let dir = dir.path();
    let target = "x86_64-linux-gnu";
    let main = lto_compile(dir, target, "main", "int run(int x) { return x * 2; }\n");
    let string = lto_compile(
        dir,
        target,
        "string",
        "typedef __SIZE_TYPE__ size_t;\n\
         void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }\n\
         void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
    );
    let fast = lto_compile(
        dir,
        target,
        "fastset",
        "typedef __SIZE_TYPE__ size_t;\n\
         void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
    );
    let libfast = llvm_ar(dir, "libfast.a", &[&fast]);
    let libc = llvm_ar(dir, "libc.a", &[&string]);
    let args = [OsStr::new("-shared"), main.as_os_str(), libfast.as_os_str(), libc.as_os_str()];
    let reference = run(&mut Command::new(reference_lld_path(Flavor::LdLld)), &args, &dir.join("ref.so"));
    assert!(reference.status.success(), "ld.lld: {}", String::from_utf8_lossy(&reference.stderr));
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(bald_executable(), bin.join("ld.lld")).unwrap();
    let bald = run(&mut Command::new(bin.join("ld.lld")), &args, &dir.join("bald.so"));
    assert!(
        bald.status.success(),
        "ld.lld 23 links (string.o, extracted for memcpy, already defines memset); bald: {}",
        String::from_utf8_lossy(&bald.stderr).lines().next().unwrap_or("")
    );
}

/// Severity: rejection. Input: compiler-generated (round-21 runtime-libcall
/// fuzzer, seed 285: a ThinLTO libcall member behind a native archive that
/// also provides `__multi3`).
///
/// wasm-ld 23 extracts a lazy bitcode member for a runtime-libcall name
/// before LTO, and every definition in that member is in the symbol table
/// when LTO code generation adds new libcall references, so those
/// references bind to it and extract no native archive member. With a full
/// LTO `main.o` multiplying two `__int128` values, a native
/// `libint128.a(multi3.o)` defining `__multi3`, and a ThinLTO
/// `libbuiltins.a(int128.o)` defining `__ashlti3` and `__multi3`,
/// `main.o libint128.a libbuiltins.a` links with the reference: `__multi3`'s
/// first lazy provider is native, so the walk skips it, `__ashlti3` extracts
/// `int128.o`, and the generated `__multi3` call binds to it. bald fails with
/// "duplicate native/LTO symbol __multi3": after LTO it extracts
/// `libint128.a(multi3.o)` for the generated reference as if `int128.o`'s
/// definition were not yet visible. The same link with a full-LTO
/// `int128.o`, or with `libbuiltins.a` before `libint128.a`, matches the
/// reference. Likely the post-LTO native replay in
/// `crates/bald-wasm-archive-lto` / `crates/bald-wasm-archive-resolve`
/// (ranks of ThinLTO runtime IR reached only by the libcall walk, see
/// "Preserve WebAssembly runtime extraction order").
#[test]
fn wasm_thin_lto_runtime_member_definitions_bind_generated_libcalls() {
    let Some(dir) = setup(Flavor::WasmLd) else { return };
    let dir = dir.path();
    let target = "wasm32-unknown-unknown";
    let main = lto_compile(
        dir,
        target,
        "main",
        "int run(int x) { volatile __int128 a = x, b = x + 1; return (int)(a * b); }\n",
    );
    let multi3 = dir.join("multi3.o");
    std::fs::write(
        dir.join("multi3.c"),
        "__int128 __multi3(__int128 a, __int128 b) { return (__int128)((unsigned long long)a * (unsigned long long)b); }\n",
    )
    .unwrap();
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-fno-builtin", "-c"])
        .arg(dir.join("multi3.c"))
        .arg("-o")
        .arg(&multi3)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let int128 = dir.join("int128.o");
    std::fs::write(
        dir.join("int128.c"),
        "__int128 __multi3(__int128 a, __int128 b) { return (__int128)((unsigned long long)a * (unsigned long long)b); }\n\
         __int128 __ashlti3(__int128 a, int b) { return a << (b & 63); }\n",
    )
    .unwrap();
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-flto=thin", "-fno-builtin", "-c"])
        .arg(dir.join("int128.c"))
        .arg("-o")
        .arg(&int128)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let native = llvm_ar(dir, "libint128.a", &[&multi3]);
    let builtins = llvm_ar(dir, "libbuiltins.a", &[&int128]);
    let args = [
        OsStr::new("--no-entry"),
        OsStr::new("--export=run"),
        main.as_os_str(),
        native.as_os_str(),
        builtins.as_os_str(),
    ];
    let reference = run(&mut Command::new(reference_lld_path(Flavor::WasmLd)), &args, &dir.join("ref.wasm"));
    assert!(reference.status.success(), "wasm-ld: {}", String::from_utf8_lossy(&reference.stderr));
    let mut command = Command::new(bald_executable());
    command.arg("--wasm");
    let bald = run(&mut command, &args, &dir.join("bald.wasm"));
    assert!(
        bald.status.success(),
        "wasm-ld 23 links (the generated __multi3 call binds to the extracted ThinLTO int128.o); bald: {}",
        String::from_utf8_lossy(&bald.stderr).lines().next().unwrap_or("")
    );
}
