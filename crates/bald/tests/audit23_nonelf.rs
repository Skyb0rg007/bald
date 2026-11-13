#![cfg(target_os = "linux")]
//! Round-23 Mach-O (ld64.lld) and WebAssembly (wasm-ld) regression re-fuzz
//! after the shared archive, LTO-binding and runtime-libcall repairs,
//! compared structurally with the pinned LLD 23.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, clang++, llvm-ar, llvm-objdump and the
/// reference `flavor` exist.
fn setup(flavor: Flavor) -> Option<tempfile::TempDir> {
    for tool in ["clang", "clang++", "llvm-ar", "llvm-objdump"] {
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

fn compile(dir: &Path, compiler: &str, target: &str, name: &str, ext: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(format!("{name}.{ext}"));
    std::fs::write(&src, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new(compiler)
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&src)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{compiler}: {}", String::from_utf8_lossy(&output.stderr));
    object
}

fn run(program: &Path, args: &[&OsStr], out: &Path) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

fn objdump(args: &[&str], image: &Path) -> String {
    let output = Command::new("llvm-objdump").args(args).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Symbol names of the weak-bind table entries (`strong` marks overrides).
fn weak_binds(image: &Path) -> Vec<String> {
    let mut names: Vec<String> = objdump(&["--macho", "--weak-bind"], image)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let name = fields.last()?;
            name.starts_with('_')
                .then(|| if fields.contains(&"strong") { format!("{name} strong") } else { (*name).to_owned() })
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Whether the Mach-O header has `MH_WEAK_DEFINES` (0x8000).
fn weak_defines(image: &Path) -> bool {
    let data = std::fs::read(image).unwrap();
    u32::from_le_bytes(data[24..28].try_into().unwrap()) & 0x8000 != 0
}

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A stand-in SDK whose `libc++.tbd` is shaped like the macOS SDK's: the
/// `libc++.1.dylib` document re-exports `libc++abi.dylib`, whose document
/// lists `operator new`/`operator delete` under `weak-symbols`.
fn cxx_sdk(dir: &Path) -> PathBuf {
    let lib = dir.join("sdk/usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1351\nexports:\n  - targets: {TARGETS}\n    symbols: [ _malloc, _free, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lib.join("libc++.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libc++.1.dylib'\n\
             current-version: 1500\nreexported-libraries:\n  - targets: {TARGETS}\n    libraries: [ '/usr/lib/libc++abi.dylib' ]\n\
             exports:\n  - targets: {TARGETS}\n    symbols: [ __ZNSt3__14coutE ]\n\
             --- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libc++abi.dylib'\n\
             current-version: 1500\nexports:\n  - targets: {TARGETS}\n    weak-symbols: [ __ZdlPv, __Znwm ]\n...\n"
        ),
    )
    .unwrap();
    dir.join("sdk")
}

/// Severity: runtime. Input: compiler-generated (round-23 Mach-O resolution
/// fuzzing: a strong definition of a name a re-exported sub-library exports
/// weak; reduced to the jemalloc/mimalloc/tcmalloc pattern of replacing the
/// global `operator new`/`operator delete` in a program linked with `-lc++`).
///
/// An image that defines, non-weak, a name some linked dylib exports as a
/// weak definition overrides it: ld64.lld 23 (like ld64) writes a `strong`
/// (`BIND_SYMBOL_FLAGS_NON_WEAK_DEFINITION`) entry for it in the weak-bind
/// table and sets `MH_WEAK_DEFINES`, so dyld's weak coalescing makes the
/// other images, here libc++/libc++abi's own allocations, use the program's
/// replacement. In the macOS SDK the weak `operator new`/`operator delete`
/// definitions belong to `libc++abi.dylib`, which `libc++.1.dylib`
/// re-exports. ld64.lld 23 records the override through the re-export too:
/// `main.o -lc++` yields `__Znwm strong` and `__ZdlPv strong` and
/// `MH_WEAK_DEFINES`, on arm64 and x86_64. bald only looks at the weak
/// exports of the directly linked dylibs: the weak-bind table is empty and
/// the header lacks `MH_WEAK_DEFINES` (with a stub that exports the weak
/// names itself, bald agrees). On macOS libc++ then keeps allocating with
/// its own `operator new` while the program frees with its replacement
/// `operator delete` (allocator mismatch). Likely
/// `crates/bald-macho-finish/src/lib.rs` and `crates/bald-macho-link/src/lib.rs`
/// (`dylib_weak_exports` collects `dylib.weak_exports` of the loaded dylibs
/// but not of their re-exported libraries).
#[test]
fn strong_override_of_a_reexported_weak_definition_is_announced() {
    let Some(dir) = setup(Flavor::Ld64Lld) else { return };
    let dir = dir.path();
    let sdk = cxx_sdk(dir);
    let source = "typedef decltype(sizeof(0)) size_t;\n\
                  extern \"C\" void *malloc(size_t);\nextern \"C\" void free(void *);\n\
                  void *operator new(size_t n) { return malloc(n); }\n\
                  void operator delete(void *p) noexcept { free(p); }\n\
                  void operator delete(void *p, size_t) noexcept { free(p); }\n\
                  int main() { int *volatile p = new int(3); int r = *p; delete p; return r - 3; }\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let object = compile(
            dir,
            "clang++",
            &format!("{arch}-apple-macos11"),
            &format!("main_{arch}"),
            "cc",
            source,
            &["-fno-exceptions"],
        );
        let args = [
            OsStr::new("-arch"),
            OsStr::new(arch),
            OsStr::new("-platform_version"),
            OsStr::new("macos"),
            OsStr::new("11.0"),
            OsStr::new("13.0"),
            OsStr::new("-syslibroot"),
            sdk.as_os_str(),
            object.as_os_str(),
            OsStr::new("-lc++"),
            OsStr::new("-lSystem"),
        ];
        let reference = dir.join(format!("ref_{arch}"));
        let output = run(&reference_lld_path(Flavor::Ld64Lld), &args, &reference);
        assert!(output.status.success(), "ld64.lld: {}", String::from_utf8_lossy(&output.stderr));
        let expected = ["__ZdlPv strong", "__Znwm strong"];
        assert_eq!(weak_binds(&reference), expected, "{arch}: reference weak binds");
        assert!(weak_defines(&reference), "{arch}: reference sets MH_WEAK_DEFINES");
        let ours = dir.join(format!("bald_{arch}"));
        let output = run(&bald_executable(), &args, &ours);
        assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
        let binds = weak_binds(&ours);
        if binds != expected || !weak_defines(&ours) {
            failures.push(format!("{arch}: weak binds {binds:?}, MH_WEAK_DEFINES {}", weak_defines(&ours)));
        }
    }
    assert!(
        failures.is_empty(),
        "the program's strong operator new/delete override libc++abi's weak definitions (re-exported by \
         libc++): ld64.lld 23 writes strong weak-bind entries and MH_WEAK_DEFINES; bald: {failures:?}"
    );
}

fn libsystem_sdk(dir: &Path) -> PathBuf {
    let lib = dir.join("sdk/usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1351\nexports:\n  - targets: {TARGETS}\n    symbols: [ _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lib.join("libdefaults.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libdefaults.dylib'\n\
             current-version: 1\nexports:\n  - targets: {TARGETS}\n    weak-symbols: [ _D0 ]\n...\n"
        ),
    )
    .unwrap();
    dir.join("sdk")
}

/// Severity: wrong-output. Input: compiler-generated (round-23 Mach-O LTO
/// fuzzing: thin-LTO executables with a `__attribute__((weak))` global
/// defined in one translation unit and read in another, the shape of a
/// default configuration value a library may replace).
///
/// A weak definition the image exports stays coalescible: every reference to
/// it goes through the GOT and the weak-bind table names it, so dyld can
/// redirect the image to the definition it selects (a non-weak definition in
/// a loaded dylib wins over the executable's weak one). ld64.lld 23 does this
/// for native objects and for `-flto=thin`: `main.o def.o -ldefaults`, both
/// objects thin LTO, with `__attribute__((weak)) int D0 = 150;` in `def.o`
/// read by both and `libdefaults.dylib` exporting `_D0` weak too (the case
/// docs/compatibility.md says bald weak-binds in an executable), exports
/// `_D0 [weak_def]` and writes a weak bind for `_D0` from `__got`, on arm64 and
/// x86_64. bald (native objects: the same) keeps `_D0` as an exported weak
/// definition but code-generates the thin-LTO modules as if it were final,
/// so both reads become direct PC-relative loads (`movl _D0(%rip)`), there is
/// no GOT slot and no weak bind (dyld_info shows none); if dyld coalesces
/// `_D0` to another image's definition (a strong override announced by a
/// loaded dylib), the executable keeps reading its own copy while the rest of
/// the process uses the other. Full LTO internalizes `_D0` in
/// both linkers. Likely `crates/bald-macho-driver-lto/src/lib.rs` (the
/// `interposable` list passed to the LTO adapter only names weak definitions
/// in `lto_preserve_set`, but ThinLTO leaves this exported weak definition in
/// place).
#[test]
fn thin_lto_keeps_exported_weak_data_coalescible() {
    let Some(dir) = setup(Flavor::Ld64Lld) else { return };
    let dir = dir.path();
    let sdk = libsystem_sdk(dir);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let def = compile(
            dir,
            "clang",
            &target,
            &format!("def_{arch}"),
            "c",
            "__attribute__((weak)) int D0 = 150;\nint f(void) { return D0; }\n",
            &["-flto=thin"],
        );
        let main = compile(
            dir,
            "clang",
            &target,
            &format!("main_{arch}"),
            "c",
            "extern int D0;\nint f(void);\nint main(void) { return D0 + f(); }\n",
            &["-flto=thin"],
        );
        let args = [
            OsStr::new("-arch"),
            OsStr::new(arch),
            OsStr::new("-platform_version"),
            OsStr::new("macos"),
            OsStr::new("11.0"),
            OsStr::new("13.0"),
            OsStr::new("-syslibroot"),
            sdk.as_os_str(),
            OsStr::new("-lSystem"),
            main.as_os_str(),
            def.as_os_str(),
            OsStr::new("-ldefaults"),
        ];
        let reference = dir.join(format!("ref_{arch}"));
        let output = run(&reference_lld_path(Flavor::Ld64Lld), &args, &reference);
        assert!(output.status.success(), "ld64.lld: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(weak_binds(&reference), ["_D0"], "{arch}: reference weak binds");
        let ours = dir.join(format!("bald_{arch}"));
        let output = run(&bald_executable(), &args, &ours);
        assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
        let exported = objdump(&["--macho", "--exports-trie"], &ours).contains("_D0 [weak_def]");
        let binds = weak_binds(&ours);
        if binds != ["_D0"] {
            failures.push(format!("{arch}: weak binds {binds:?} (exports _D0 weak: {exported})"));
        }
    }
    assert!(
        failures.is_empty(),
        "the exported weak `_D0` must stay reachable through a weak-bound GOT slot (ld64.lld 23); bald: {failures:?}"
    );
}

/// Severity: rejection. Input: compiler-generated (round-23 wasm-ld
/// resolution fuzzing; a non-PIC program reading an optional
/// `extern __attribute__((weak))` variable that a library archive defines in
/// a member nothing extracts, linked with
/// `--unresolved-symbols=import-dynamic`).
///
/// A weak reference does not extract an archive member, and wasm-ld 23 does
/// not treat a name that is still lazy (an unextracted member defines it) as
/// unresolved: `--unresolved-symbols=import-dynamic` leaves it alone and it
/// resolves to address 0 like any absent weak symbol, so `main.o libcfg.a`
/// links and the program sees `&D0 == 0` (prints -9). Only when no archive
/// defines the name does wasm-ld try to import it and reject the non-PIC
/// `R_WASM_MEMORY_ADDR_*` relocation. bald handles the lazy name like an
/// unresolved one and rejects the link with "relocation
/// R_WASM_MEMORY_ADDR_SLEB cannot be used against symbol `D0`; recompile
/// with -fPIC" (the same with a bitcode member, a hidden definition, or
/// `--gc-sections`). Weak function references are unaffected. Likely
/// `crates/bald-wasm-imports/src/imports.rs` (import-dynamic classification
/// of undefined data symbols).
#[test]
fn weak_data_reference_to_a_lazy_member_is_not_imported_dynamically() {
    let Some(dir) = setup(Flavor::WasmLd) else { return };
    if !tool_available("node") {
        eprintln!("skipping: node not available");
        return;
    }
    let dir = dir.path();
    let target = "wasm32-unknown-unknown";
    let main = compile(
        dir,
        "clang",
        target,
        "main",
        "c",
        "__attribute__((import_module(\"env\"), import_name(\"print\"))) void print(int);\n\
         extern __attribute__((weak)) int D0;\n\
         __attribute__((export_name(\"get\"))) int get(void) { return &D0 ? D0 : -9; }\n\
         void _start(void) { print(get()); }\n",
        &[],
    );
    let member = compile(dir, "clang", target, "cfg", "c", "int D0 = 250;\n", &[]);
    let archive = dir.join("libcfg.a");
    assert!(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&member).status().unwrap().success());
    let args = [OsStr::new("--unresolved-symbols=import-dynamic"), main.as_os_str(), archive.as_os_str()];
    let reference = run(&reference_lld_path(Flavor::WasmLd), &args, &dir.join("ref.wasm"));
    assert!(reference.status.success(), "wasm-ld: {}", String::from_utf8_lossy(&reference.stderr));
    let runner = dir.join("run.js");
    std::fs::write(
        &runner,
        "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[2]));\n\
         const out = [];\n\
         const i = new WebAssembly.Instance(m, { env: { print: (x) => out.push(x) } });\n\
         i.exports._start();\nconsole.log(out.join(' '));\n",
    )
    .unwrap();
    let ran = Command::new("node").arg(&runner).arg(dir.join("ref.wasm")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "-9", "reference program output");
    let mut command = Command::new(bald_executable());
    command.arg("--wasm");
    let bald = command
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .args(args)
        .arg("-o")
        .arg(dir.join("bald.wasm"))
        .output()
        .unwrap();
    assert!(
        bald.status.success(),
        "wasm-ld 23 leaves the lazy, weakly referenced `D0` unimported (address 0); bald rejected the link: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
    let ran = Command::new("node").arg(&runner).arg(dir.join("bald.wasm")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "-9", "bald program output");
}

/// Severity: rejection. Input: compiler-generated (round-23 Mach-O LTO
/// resolution fuzzing: a native static library whose member carries a weak
/// default of a hook, referencing a platform variable the program does not
/// provide, while the program's own `-flto` object supplies the hook).
///
/// When a weak definition loses to an earlier one, the losing body is
/// coalesced away and its relocations are never looked at, so its unresolved
/// references are not errors: with native objects, `main.o hook.o
/// libplatform.a`, where `hook.o` defines a weak `hook` and
/// `libplatform.a(platform.o)` (loaded for `api`) a weak `hook` reading the
/// undefined `platform_value`, both ld64.lld 23 and bald link (arm64 and
/// x86_64). ld64.lld 23 keeps doing so on x86_64 when `hook.o` is built with
/// `-flto` or `-flto=thin`. bald then reports "undefined symbol
/// _platform_value" for `libplatform.a(platform.o)` and refuses the link:
/// the native loser is discarded only when the winner is native. (On arm64
/// ld64.lld 23 also reports it, because it attributes the arm64 relocation to
/// the section's `ltmp0` symbol rather than to the coalesced `hook`.)
/// Likely `crates/bald-macho-driver-lto/src/weak.rs` / the post-LTO
/// re-resolution in `crates/bald-macho-driver-lto/src/lib.rs` (native weak
/// bodies that lose to IR definitions keep their undefined references).
#[test]
fn native_weak_loser_to_an_lto_definition_does_not_need_its_references() {
    let Some(dir) = setup(Flavor::Ld64Lld) else { return };
    let dir = dir.path();
    let sdk = libsystem_sdk(dir);
    let target = "x86_64-apple-macos11";
    let main = compile(
        dir,
        "clang",
        target,
        "main",
        "c",
        "int hook(int), api(int);\nint main(void) { return hook(1) + api(2); }\n",
        &[],
    );
    let platform = compile(
        dir,
        "clang",
        target,
        "platform",
        "c",
        "extern int platform_value;\n\
         __attribute__((weak, noinline)) int hook(int x) { return x + platform_value; }\n\
         int api(int x) { return x; }\n",
        &[],
    );
    let archive = dir.join("libplatform.a");
    assert!(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&platform).status().unwrap().success());
    let mut failures = Vec::new();
    for lto in ["-flto=full", "-flto=thin"] {
        let tag = &lto[6..];
        let hook = compile(
            dir,
            "clang",
            target,
            &format!("hook_{tag}"),
            "c",
            "__attribute__((weak, noinline)) int hook(int x) { return x + 1; }\n",
            &[lto],
        );
        let args = [
            OsStr::new("-arch"),
            OsStr::new("x86_64"),
            OsStr::new("-platform_version"),
            OsStr::new("macos"),
            OsStr::new("11.0"),
            OsStr::new("13.0"),
            OsStr::new("-syslibroot"),
            sdk.as_os_str(),
            OsStr::new("-lSystem"),
            main.as_os_str(),
            hook.as_os_str(),
            archive.as_os_str(),
        ];
        let output = run(&reference_lld_path(Flavor::Ld64Lld), &args, &dir.join(format!("ref_{tag}")));
        assert!(output.status.success(), "ld64.lld {lto}: {}", String::from_utf8_lossy(&output.stderr));
        let output = run(&bald_executable(), &args, &dir.join(format!("bald_{tag}")));
        if !output.status.success() {
            failures.push(format!("{lto}: {}", String::from_utf8_lossy(&output.stderr).trim()));
        }
    }
    assert!(
        failures.is_empty(),
        "the weak `hook` of platform.o loses to the earlier LTO definition, so ld64.lld 23 ignores its reference \
         to `_platform_value`; bald refused the link: {failures:?}"
    );
}
