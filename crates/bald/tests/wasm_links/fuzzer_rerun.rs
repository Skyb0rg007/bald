#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 19): re-run of the round-14..18
//! wasm-ld fuzzers (resolution, layout, LTO x PIC, incremental) against the
//! post-round-18 repairs, plus matrices around those repairs (explicit
//! exports through aliases, weak references across LTO, PIE LTO visibility,
//! runtime-library IR parse order), comparing bald with the pinned LLD 23.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles C `source` at -O2 for wasm32 with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let output = command.args(args).arg("-o").arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "{} failed: {}",
        if reference { "wasm-ld" } else { "bald" },
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn wasm_name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The module's export names, in section order.
fn exports(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut exports = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 7 {
            for _ in 0..leb(&bytes, &mut at) {
                exports.push(wasm_name(&bytes, &mut at));
                at += 1;
                leb(&bytes, &mut at);
            }
        }
        at = end;
    }
    exports
}

/// Severity: wrong-output. Input: compiler-generated (round-19 alias x
/// `export_name` matrix around the repair "Preserve explicit Wasm exports
/// when a prevailing alias retains the body").
///
/// wasm-ld 23 attaches an object's explicit export name (`export_name`) to
/// that object's own definition of the function symbol; when that
/// definition loses symbol resolution, the name is not exported, even if
/// another alias of the same body still prevails. With `lib.o` defining
/// `__attribute__((weak, export_name("wasm_allocate"))) void
/// *default_allocate(unsigned long)` plus a strong
/// `void *allocate(unsigned long) __attribute__((alias("default_allocate")))`,
/// and `app.o` overriding `default_allocate` strongly and calling both,
/// `--no-entry --export=run` exports only `memory, run` (either input order,
/// also with `--no-gc-sections`, `-pie` and `-shared`). bald also exports
/// `wasm_allocate`, and binds it to app.o's overriding `default_allocate`,
/// a function the library never named: the host sees an export the
/// reference module does not have. Before the repair bald matched the
/// reference; the new `RetainedAlias` slot exports the losing definition's
/// name whenever any later alias of its body prevails. Likely
/// `crates/bald-wasm-gc-walk/src/lib.rs` (`ExportSymbol::RetainedAlias`).
#[test]
fn losing_export_name_definition_is_not_exported_through_a_prevailing_alias() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let lib = wasm_compile(
        dir,
        "lib",
        "__attribute__((weak, export_name(\"wasm_allocate\"))) void *default_allocate(unsigned long n) {\n\
         \x20 static char pool[1024];\n  return pool + n;\n}\n\
         void *allocate(unsigned long) __attribute__((alias(\"default_allocate\")));\n",
        &[],
    );
    let app = wasm_compile(
        dir,
        "app",
        "static char arena[4096];\n\
         void *default_allocate(unsigned long n) { return arena + n; }\n\
         void *allocate(unsigned long);\n\
         int run(int x) { return (char *)allocate(x) - (char *)default_allocate(0); }\n",
        &[],
    );
    let mut failures = Vec::new();
    for inputs in [[&app, &lib], [&lib, &app]] {
        let args = [OsStr::new("--no-entry"), OsStr::new("--export=run"), inputs[0].as_os_str(), inputs[1].as_os_str()];
        let reference = dir.join("ref.wasm");
        let ours = dir.join("bald.wasm");
        wasm_link(true, &args, &reference);
        wasm_link(false, &args, &ours);
        let ref_exports = exports(&reference);
        assert!(!ref_exports.contains(&"wasm_allocate".to_owned()), "wasm-ld: {ref_exports:?}");
        let bald_exports = exports(&ours);
        if bald_exports != ref_exports {
            failures.push(format!("reference {ref_exports:?}, bald {bald_exports:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "the losing weak definition's export_name is not exported through its prevailing alias: {failures:?}"
    );
}

/// Severity: rejection. Input: compiler-generated (round-19 runtime-libcall
/// provider matrix around "Complete WebAssembly parse order for retained
/// runtime IR"; cases 4/82/88/140 had two `__multi3` providers).
///
/// Before LTO, wasm-ld 23 walks LLVM's runtime-libcall names one at a time
/// (`handleLibcall`) and extracts the lazy bitcode member that defines the
/// name only if the name is still lazy at that point; a member extracted for
/// an earlier libcall defines its other libcalls, so later names no longer
/// pull other providers. With an LTO `main.o`, `libfast.a` holding a bitcode
/// `memset` and `libc.a` holding a bitcode `string.o` that defines both
/// `memcpy` and `memset`, `main.o libfast.a libc.a` links with the reference
/// (`memcpy` comes first, extracts `string.o`, and `memset` is then defined).
/// bald collects every libcall name whose first provider is lazy bitcode
/// into one set and extracts all of those providers together, so it also
/// pulls `libfast.a(fastset.o)` and fails with "duplicate LTO symbol memset".
/// With a weak `memset` in `fastset.o` bald links but keeps the unneeded
/// member, whose constructor then runs (the reference never extracts it).
/// The ld.lld personality shows the same rejection for x86-64 ELF bitcode.
/// Likely `crates/bald-wasm-archive-lto/src/lib.rs` (`runtime.preselected`
/// inserts all providers into `runtime.needed` at once instead of
/// extracting sequentially).
#[test]
fn runtime_libcall_providers_are_extracted_one_libcall_at_a_time() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    if !tool_available("llvm-ar") {
        eprintln!("skipping: llvm-ar not available");
        return;
    }
    let main = wasm_compile(dir, "main", "int run(int x) { return x * 2; }\n", &["-flto"]);
    let string = wasm_compile(
        dir,
        "string",
        "typedef __SIZE_TYPE__ size_t;\n\
         void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }\n\
         void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
        &["-flto"],
    );
    let fast = wasm_compile(
        dir,
        "fastset",
        "typedef __SIZE_TYPE__ size_t;\n\
         void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
        &["-flto"],
    );
    for (archive, member) in [("libfast.a", &fast), ("libc.a", &string)] {
        let status = Command::new("llvm-ar").arg("rcs").arg(dir.join(archive)).arg(member).status().unwrap();
        assert!(status.success());
    }
    let (libfast, libc) = (dir.join("libfast.a"), dir.join("libc.a"));
    let args =
        [OsStr::new("--no-entry"), OsStr::new("--export=run"), main.as_os_str(), libfast.as_os_str(), libc.as_os_str()];
    wasm_link(true, &args, &dir.join("ref.wasm"));
    let mut command = Command::new(bald_executable());
    let output =
        command.env("BALD_CACHE", "0").arg("--wasm").args(args).arg("-o").arg(dir.join("bald.wasm")).output().unwrap();
    assert!(
        output.status.success(),
        "wasm-ld links (string.o, extracted for memcpy, already defines memset); bald: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
}

/// Runs bald with `args`, returning (success, stderr); fails the test on a panic.
fn bald_link(args: &[&OsStr], out: &Path) -> (bool, String) {
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .arg("--wasm")
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
}

fn llvm_ar(dir: &Path, archive: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(archive);
    let status = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).status().unwrap();
    assert!(status.success());
    path
}

/// Severity: crash. Input: compiler-generated (round-19 runtime-libcall
/// provider matrix, case 75; incomplete repair of "Complete
/// WebAssembly parse order for retained runtime IR").
///
/// wasm-ld 23 extracts a lazy bitcode member that defines a runtime libcall
/// before LTO; a native weak definition of one of its libcalls simply loses
/// to (or beats, by input order) the bitcode one. With an LTO `main.o`, an
/// LTO-built `libc.a(string.o)` defining `memcpy` and `memset`, and a native
/// `fallback.o` with `__attribute__((weak)) void *memset(...)` (a common
/// freestanding fallback), `--no-entry --export=run` links with the
/// reference in either order of `libc.a` and `fallback.o`. bald panics with
/// "no entry found for key" at `crates/bald-wasm-lto/src/lto.rs:528`
/// (`resolution.input_order[&self.names[i]]`): `string.o`, selected only as
/// a runtime provider, is missing from the input ranks. The repair appended
/// such unreached runtime IR to `bitcode_parse`/`file_parse` in
/// `crates/bald-wasm-load-order/src/load_order.rs` but not to
/// `mixed_parse`, from which `bald_wasm_archive_lto::order::parse_ranks`
/// builds `input_order`.
#[test]
fn runtime_bitcode_provider_with_native_weak_libcall_does_not_crash() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    if !tool_available("llvm-ar") {
        eprintln!("skipping: llvm-ar not available");
        return;
    }
    let main = wasm_compile(dir, "main", "int run(int x) { return x * 2; }\n", &["-flto"]);
    let string = wasm_compile(
        dir,
        "string",
        "typedef __SIZE_TYPE__ size_t;\n\
         void *memcpy(void *d, const void *s, size_t n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }\n\
         void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
        &["-flto"],
    );
    let fallback = wasm_compile(
        dir,
        "fallback",
        "typedef __SIZE_TYPE__ size_t;\n\
         __attribute__((weak)) void *memset(void *d, int c, size_t n) { char *a = d; while (n--) *a++ = c; return d; }\n",
        &[],
    );
    let libc = llvm_ar(dir, "libc.a", &[&string]);
    let mut failures = Vec::new();
    for inputs in [[&libc, &fallback], [&fallback, &libc]] {
        let args = [
            OsStr::new("--no-entry"),
            OsStr::new("--export=run"),
            main.as_os_str(),
            inputs[0].as_os_str(),
            inputs[1].as_os_str(),
        ];
        wasm_link(true, &args, &dir.join("ref.wasm"));
        let (ok, stderr) = bald_link(&args, &dir.join("bald.wasm"));
        if !ok {
            failures.push(stderr.lines().take(2).collect::<Vec<_>>().join(" | "));
        }
    }
    assert!(failures.is_empty(), "wasm-ld links both orders; bald: {failures:?}");
}

/// Severity: crash. Input: compiler-generated (round-19 runtime-libcall
/// provider matrix, cases 65/83/122/123).
///
/// A call to a runtime libcall that LTO code generation introduces (here
/// `__multi3` for a 128-bit multiply) extracts a native archive member after
/// LTO, as in wasm-ld 23; a weak definition in that member loses to the
/// bitcode program's strong one. With an LTO `main.o` (`mul` multiplying two
/// `__int128`s, `run` calling `get`), an LTO `get.o` defining `get`, and a
/// native `libbuiltins.a(multi3.o)` defining `__multi3` plus a weak default
/// `get`, `--no-entry --export=run --export=mul` links with the reference
/// (`run(3)` returns 9). bald panics with "no entry found for key" at
/// `crates/bald-wasm-archive-lto/src/lib.rs:171`
/// (`input_order[&objects[oi].name]` while collecting native definitions
/// for the next LTO round): the member extracted for the generated
/// reference has no input rank. Likely `crates/bald-wasm-archive-lto` /
/// `crates/bald-wasm-archive-resolve` (`parse_ranks` built from a replay that
/// does not include members selected after the first LTO).
#[test]
fn native_libcall_member_extracted_after_lto_does_not_crash() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    if !tool_available("llvm-ar") {
        eprintln!("skipping: llvm-ar not available");
        return;
    }
    let main = wasm_compile(
        dir,
        "main",
        "int get(int);\n\
         void mul(__int128 *r, const __int128 *a, const __int128 *b) { *r = *a * *b; }\n\
         int run(int x) { return get(x); }\n",
        &["-flto"],
    );
    let get = wasm_compile(dir, "get", "int get(int x) { return x * 3; }\n", &["-flto"]);
    let multi3 = wasm_compile(
        dir,
        "multi3",
        "__int128 __multi3(__int128 a, __int128 b) {\n\
         \x20 unsigned long long al = a, bl = b, ah = a >> 64, bh = b >> 64;\n\
         \x20 return (__int128)(al * bl) + ((__int128)(ah * bl + al * bh) << 64);\n\
         }\n\
         __attribute__((weak)) int get(int x) { return -1; }\n",
        &[],
    );
    let builtins = llvm_ar(dir, "libbuiltins.a", &[&multi3]);
    let args = [
        OsStr::new("--no-entry"),
        OsStr::new("--export=run"),
        OsStr::new("--export=mul"),
        main.as_os_str(),
        get.as_os_str(),
        builtins.as_os_str(),
    ];
    wasm_link(true, &args, &dir.join("ref.wasm"));
    let (ok, stderr) = bald_link(&args, &dir.join("bald.wasm"));
    assert!(ok, "wasm-ld links; bald: {}", stderr.lines().take(2).collect::<Vec<_>>().join(" | "));
}
