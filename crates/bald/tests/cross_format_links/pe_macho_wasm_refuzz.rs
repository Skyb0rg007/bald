//! Round-34 regression re-fuzz of PE/COFF, Mach-O and Wasm after the
//! round-33 repair wave: neighbours of repaired native/bitcode mixing rules
//! that still diverge from LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld, reference_lld_path};
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory holding an `ld.lld` symlink to bald, for clang's `--ld-path`.
fn bald_ld_lld(t: &P) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// `clang --target=<target>` driving `linker` as MinGW ld.lld.
fn mingw_clang(t: &P, target: &str, linker: &Path, args: &[&str]) -> String {
    let mut command = Command::new("clang");
    command.current_dir(t.path(""));
    if let Some(sysroot) = std::env::var_os("BALD_A34_MINGW_SYSROOT") {
        command.arg("--sysroot").arg(sysroot);
        let gcc = Command::new(format!("{target}-gcc"))
            .arg("-print-libgcc-file-name")
            .output()
            .expect("configured MinGW SDK needs its GCC driver");
        assert!(gcc.status.success(), "MinGW GCC: {}", String::from_utf8_lossy(&gcc.stderr));
        let library = PathBuf::from(String::from_utf8(gcc.stdout).unwrap().trim());
        assert!(library.is_file(), "MinGW GCC did not locate libgcc: {}", library.display());
        command.arg("-L").arg(library.parent().unwrap());
    }
    run(command
        .arg(format!("--target={target}"))
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .args(args)
        .env("BALD_CACHE", "0"))
}

/// The names in a DLL's export table, sorted.
fn exports(dll: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-readobj").arg("--coff-exports").arg(dll));
    let mut names: Vec<String> =
        text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
    names.sort();
    names
}

/// Severity: wrong-output. Input: compiler-generated (clang `-flto` for
/// MinGW: a DLL source with a weak default hook,
/// `__attribute__((weak)) int hook(int x) { return x + 1; }`, next to an
/// ordinary `api` function, nothing marked `dllexport`; found by the
/// round-33/34 MinGW native/bitcode mixing fuzzer, class KWEXP).
/// The MinGW driver auto-exports every definition. LLD 23 exports `api`
/// and `hook` (x86-64 and i686, with or without `--export-all-symbols`):
/// the definitions its LTO emits are `Defined` in its symbol table, which
/// is what the auto-exporter walks. bald exports only `api`: the LTO object
/// defines `hook` as a weak external (`.weak.hook.default.api`), and
/// `bald-pe-write-exports::add_all_symbols` only takes
/// `IMAGE_SYM_CLASS_EXTERNAL` definitions. A program using `hook` from the
/// DLL then fails to link against bald's import library. The round-31
/// repair (audit31_wrap::lld_mingw_lto_wrapped_definitions_are_auto_exported)
/// covered only `--wrap` names. Native weak definitions are exported by
/// neither linker.
#[test]
fn lld_mingw_lto_weak_definition_is_auto_exported() {
    if !has("clang") || !has("llvm-readobj") || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: clang, llvm-readobj or the MinGW toolchain is unavailable");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("c.c"),
        "__attribute__((weak)) int hook(int x) { return x + 1; }\nint api(int x) { return hook(x) * 2; }\n",
    )
    .unwrap();
    let target = "x86_64-w64-mingw32";
    mingw_clang(&t, target, &reference, &["-O1", "-flto", "-c", "c.c", "-o", "c.o"]);
    let link = |linker: &Path, out: &str| {
        mingw_clang(&t, target, linker, &["-shared", "-o", out, "c.o"]);
        exports(&t.path(out))
    };
    let want = link(&reference, "ref.dll");
    assert_eq!(want, ["api", "hook"], "LLD 23 auto-exports the weak LTO definition");
    let got = link(&bald_ld_lld(&t), "bald.dll");
    assert_eq!(got, want, "bald's export table (LLD 23's)");
    // Native COFF weak externals keep their existing exclusion policy.
    mingw_clang(&t, target, &reference, &["-O1", "-c", "c.c", "-o", "native.o"]);
    for (linker, output) in [(&reference, "native-ref.dll"), (&bald_ld_lld(&t), "native-bald.dll")] {
        mingw_clang(&t, target, linker, &["-shared", "-o", output, "native.o"]);
        assert_eq!(exports(&t.path(output)), ["api"]);
    }
    // An uncalled IR weak default is still an exported API and a GC root.
    std::fs::write(
        t.path("unused.c"),
        "__attribute__((weak)) int hook(int x) { return x + 1; }\nint api(int x) { return x * 2; }\n",
    )
    .unwrap();
    for mode in ["-flto", "-flto=thin"] {
        mingw_clang(&t, target, &reference, &["-O1", mode, "-ffunction-sections", "-c", "unused.c", "-o", "unused.o"]);
        for (linker, output) in [(&reference, "unused-ref.dll"), (&bald_ld_lld(&t), "unused-bald.dll")] {
            mingw_clang(&t, target, linker, &["-shared", "-Wl,--gc-sections", "-o", output, "unused.o"]);
            assert_eq!(exports(&t.path(output)), ["api", "hook"], "{mode}: {output}");
        }
    }
}

/// Severity: rejection. Input: compiler-generated (clang++ for
/// `x86_64-pc-windows-msvc`: a hook with a weak default,
/// `extern "C" __attribute__((weak)) int hook()`, in two `-flto` (or
/// `-flto=thin`) translation units, both of which also use a header inline
/// function `shared()` that a native object uses too; found by the round-34
/// re-run of the round-33 COFF native/bitcode mixing fuzzer, msvc seed 44).
/// clang names each weak default after a symbol of its module, here both
/// `.weak.hook.default.?shared@@YAHXZ`. lld-link 23 links (and so does
/// MinGW ld.lld, `.weak.hook.default._Z6sharedv`); the program returns the
/// hook's value. bald refuses: `duplicate COMDAT
/// .weak.hook.default.?shared@@YAHXZ in <lto-selection:0> and
/// <lto-selection:1>`. Without the native `shared` copy, or with either
/// weak default native, bald links. The round-33 repair of
/// audit33_coffmix::lld_lto_weak_default_and_strong_override_next_to_a_native_inline_copy_link
/// only handles a weak default displaced by a strong override; here no
/// definition is strong. Likely `crates/bald-pe-driver-lto/src/comdat.rs`
/// / `weak.rs` (the rejected second weak default is not localized).
#[test]
fn lld_lto_two_weak_defaults_next_to_a_native_inline_copy_link() {
    if !tools() || !has("clang++") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let cc = |name: &str, source: &str, flags: &[&str]| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("obj");
        run(Command::new("clang++")
            .args(["--target=x86_64-pc-windows-msvc", "-O1", "-std=c++17", "-c"])
            .args(flags)
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let runtime = cc(
        "rt.cpp",
        "extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         extern \"C\" int pmain();\nextern \"C\" void mainCRTStartup() { ExitProcess(pmain()); }\n",
        &[],
    );
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "inline int shared() { return 2; }\n";
    let main = cc("m.cpp", "extern \"C\" int hook();\nextern \"C\" int pmain() { return 40 + hook(); }\n", &[]);
    let native = cc("n.cpp", &format!("{header}int (*volatile native_ref)() = shared;\n"), &[]);
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let defaults = [1, 2].map(|i| {
            cc(
                &format!("d{i}-{label}.cpp"),
                &format!(
                    "{header}int (*volatile ref{i})() = shared;\n\
                     extern \"C\" __attribute__((weak)) int hook() {{ return {i}; }}\n"
                ),
                &[mode],
            )
        });
        let inputs = [
            runtime.as_path(),
            main.as_path(),
            native.as_path(),
            defaults[0].as_path(),
            defaults[1].as_path(),
            kernel32.as_path(),
        ];
        let mut bald = bald_as_lld_link(t.dir.path());
        bald.env("BALD_CACHE", "0");
        let [(reference, expected), (bald, actual)] =
            [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
                let image = t.path(&format!("{label}.{who}.exe"));
                let output = command
                    .current_dir(t.dir.path())
                    .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                    .arg(format!("/out:{}", image.display()))
                    .args(inputs)
                    .output()
                    .unwrap();
                (output, image)
            });
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(
            bald.status.success(),
            "{mode}: bald refuses two bitcode weak defaults next to a native inline copy: {}",
            String::from_utf8_lossy(&bald.stderr)
        );
        if let Some(mut want) = pe_command(&expected) {
            let want = want.output().unwrap().status.code().expect("reference PE program must run");
            assert_eq!(want, 42, "reference PE must execute the later weak definition");
            let got = pe_command(&actual).unwrap().output().unwrap().status.code().expect("bald PE program must run");
            assert_eq!(got, want, "{mode}: the same weak default prevails");
        }
    }
}

/// A stand-in SDK with a libSystem stub for ld64.lld links.
fn macho_sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    root
}

/// The value of the coalesced weak `_pick` in a Mach-O image.
fn macho_pick(image: &Path) -> u32 {
    let data = std::fs::read(image).unwrap();
    let symbols = symbol_table(&data);
    let pick = symbols.iter().find(|s| s.name == "_pick").expect("_pick is defined");
    let value = read_at_vmaddr(&data, pick.n_value, 4).expect("_pick has contents");
    u32::from_le_bytes(value.try_into().unwrap())
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `arm64-apple-macos11`: `main.o liba.a b.o`, where `main.o` calls `use_a`
/// from `liba.a(a.o)` and `use_b` from `b.o`, and `a.o`/`b.o` each have a
/// weak `int pick` (7001 / 7002); some inputs built with `-flto` or
/// `-flto=thin`; found by the round-34 re-run of the round-33 Mach-O
/// native/bitcode coalescing fuzzer, seed 166, and reduced by hand).
/// ld64.lld 23 loads an archive member as soon as it reaches the archive
/// when a name the member defines is already undefined, also when the
/// requesting object or the members are bitcode, so `a.o`'s definitions
/// come first and the image keeps `pick = 7001`. bald keeps `pick = 7002`
/// when `main.o` is bitcode (members native), and when both `a.o` and `b.o`
/// are bitcode (`-flto=thin`, or one full and one thin): the lazily
/// extracted member still follows the later input. The round-33 repair of
/// audit33_machomix::lazily_loaded_archive_member_precedes_later_inputs
/// (`crates/bald-macho-driver-archive/src/ordered.rs`, read order of eager
/// objects) covers only native objects and members; the LTO input order /
/// bitcode undefined names do not take part. Which weak definition is kept
/// (and the constructor order) is runtime-visible.
#[test]
fn lld_macho_lazily_loaded_member_precedes_later_inputs_with_bitcode() {
    if !have_tools() || !has("llvm-ar") {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = macho_sdk(&t);
    let target = ["clang", "-target", "arm64-apple-macos11"];
    let source = |side: &str, value: u32| {
        format!(
            "int puts(const char *);\n__attribute__((weak)) int pick = {value};\n\
             __attribute__((constructor)) void ctor_{side}(void) {{ puts(\"{side}\"); }}\n\
             int use_{side}(void) {{ return pick; }}\n"
        )
    };
    let mut failures = Vec::new();
    for (tag, main_mode, member_mode) in
        [("bitcode-main", "-flto", "-O1"), ("thin-members", "-O1", "-flto=thin"), ("full-main", "-flto=thin", "-O1")]
    {
        let main = t.compile(
            &target,
            &format!("main-{tag}.c"),
            "int use_a(void), use_b(void);\nint main(void) { return use_a() + use_b(); }\n",
            &["-O1", main_mode],
        );
        let a = t.compile(&target, &format!("a-{tag}.c"), &source("a", 7001), &["-O1", member_mode]);
        let b = t.compile(&target, &format!("b-{tag}.c"), &source("b", 7002), &["-O1", member_mode]);
        let liba = t.path(&format!("liba-{tag}.a"));
        run(Command::new("llvm-ar").arg("rcs").arg(&liba).arg(&a));
        let images =
            [("ref", reference_lld_path(Flavor::Ld64Lld)), ("bald", bald_executable())].map(|(who, linker)| {
                let image = t.path(&format!("{tag}.{who}"));
                let out = Command::new(linker)
                    .env("BALD_CACHE", "0")
                    .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
                    .arg(&root)
                    .arg("-lSystem")
                    .arg("-o")
                    .arg(&image)
                    .args([&main, &liba, &b])
                    .output()
                    .unwrap();
                assert_success(&out, who);
                image
            });
        let want = macho_pick(&images[0]);
        assert_eq!(want, 7001, "{tag}: ld64.lld 23 keeps liba.a(a.o)'s weak pick");
        let got = macho_pick(&images[1]);
        if got != want {
            failures.push(format!("{tag}: pick = {got}"));
        }
    }
    assert!(
        failures.is_empty(),
        "ld64.lld 23 loads liba.a(a.o) when it reaches liba.a, before b.o, so a.o's weak `pick = 7001` is kept; \
         bald placed the lazily loaded member after the later input: {failures:?}"
    );
}

/// Read an unsigned LEB128 at `*at`.
fn leb(bytes: &[u8], at: &mut usize) -> usize {
    let (mut value, mut shift) = (0usize, 0);
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// The export names of a Wasm module, in export-section order.
fn wasm_exports(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at);
        let end = at + size;
        if id == 7 {
            let count = leb(&bytes, &mut at);
            return (0..count)
                .map(|_| {
                    let len = leb(&bytes, &mut at);
                    let name = String::from_utf8_lossy(&bytes[at..at + len]).into_owned();
                    at += len + 1;
                    leb(&bytes, &mut at);
                    name
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// Severity: wrong-output. Input: compiler-generated (clang C for wasm32:
/// a weak `shared` defined by an unextracted `-flto=thin` (or `-flto`) lazy
/// member, `--start-lib l.o --end-lib` or `l.a`, listed before the native
/// object `m.o` that defines `first`, the weak `shared` and `last`, linked
/// with `--export-all`; found by the round-34 re-run of the round-33 Wasm
/// native/bitcode mixing fuzzer, seeds 2097 and 2190).
/// wasm-ld 23 inserts a lazy member's names into its symbol table when it
/// reads the member, so `shared` keeps that earlier position when `m.o`
/// later defines it, and the export section reads `shared, first, last`
/// (exactly as for a native lazy member, which bald matches). With a
/// bitcode lazy member bald exports `first, shared, last`. Repair 3de09cf74
/// ("Replay lazy wasm symbol ranks when a later native definition exports
/// the name", `crates/bald-wasm-archive-resolve/src/archive_resolve.rs`)
/// does not cover this: with a bitcode lazy member the rank replay never
/// applies. Export order is what
/// `WebAssembly.Module.exports()` and `instance.exports` iteration report.
#[test]
fn lld_wasm_bitcode_lazy_member_keeps_its_symbol_rank_for_export_order() {
    if !has("clang") || !has("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let reference = reference_lld_path(Flavor::WasmLd);
    if !reference.is_file() {
        eprintln!("skipping: no reference wasm-ld");
        return;
    }
    let t = P::new();
    let cc = |name: &str, source: &str, flags: &[&str]| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        run(Command::new("clang").args(["--target=wasm32", "-O1", "-c"]).args(flags).arg(&path).arg("-o").arg(&object));
        object
    };
    let main = cc(
        "m.c",
        "void first(void) {}\n__attribute__((weak)) int shared(void) { return 1; }\nvoid last(void) {}\n",
        &[],
    );
    for mode in ["native", "-flto=thin", "-flto"] {
        let label = mode.trim_start_matches('-');
        let mode_flags = [mode];
        let lazy = cc(
            &format!("l-{label}.c"),
            "__attribute__((weak)) int shared(void) { return 2; }\nint unused_member(void) { return 3; }\n",
            if mode == "native" { &[] } else { &mode_flags },
        );
        let archive = t.path(&format!("{label}.a"));
        run(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&lazy));
        for archived in [false, true] {
            let link = |linker: &Path, who: &str| {
                let out = t.path(&format!("{label}-{archived}.{who}.wasm"));
                let mut command = Command::new(linker);
                command.env("BALD_CACHE", "0").args(["--no-entry", "--export-all"]);
                if archived {
                    command.arg(&archive);
                } else {
                    command.arg("--start-lib").arg(&lazy).arg("--end-lib");
                }
                run(command.arg(&main).arg("-o").arg(&out));
                let names = wasm_exports(&out);
                assert!(
                    !names.iter().any(|name| name == "unused_member"),
                    "{mode} archive={archived}: lazy member extracted"
                );
                names.into_iter().filter(|n| ["shared", "first", "last"].contains(&n.as_str())).collect::<Vec<_>>()
            };
            let want = link(&reference, "ref");
            assert_eq!(
                want,
                ["shared", "first", "last"],
                "{mode} archive={archived}: wasm-ld 23 keeps the lazy name's rank"
            );
            let wasm_ld = t.path("wasm-ld");
            if !wasm_ld.exists() {
                std::os::unix::fs::symlink(bald_executable(), &wasm_ld).unwrap();
            }
            assert_eq!(link(&wasm_ld, "bald"), want, "{mode} archive={archived}: bald's export order (wasm-ld 23's)");
        }
    }
}

/// The dylib load commands of a 64-bit Mach-O image, as `(weak, install name)`.
fn macho_dylib_loads(image: &Path) -> Vec<(bool, String)> {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let count = u32_at(16) as usize;
    let mut at = 32;
    let mut loads = Vec::new();
    for _ in 0..count {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            let name = name.split(|&b| b == 0).next().unwrap();
            loads.push((cmd != 0xc, String::from_utf8_lossy(name).into_owned()));
        }
        at += size;
    }
    loads
}

/// Severity: wrong-output. Input: compiler-generated (round-34 re-run of the
/// round-30 Mach-O `--incremental` weak-import fuzzer, seed 4057, reduced:
/// an arm64 executable linked `-dead_strip` against `libouter.dylib`, which
/// re-exports `libinner.dylib`; an unused helper takes the address of
/// `ifn`, a `weak_import` function of `libinner`; an edit removes that
/// reference).
/// ld64.lld 23 (and bald's own full link) write `LC_LOAD_WEAK_DYLIB
/// libinner` while the dead weak reference exists, and no load command for
/// `libinner` once nothing names it. The cached patch (`patch-link`) keeps
/// a load command for `libinner` and makes it a strong `LC_LOAD_DYLIB`, so
/// the patched executable fails to launch where `libinner` is absent, while
/// the fresh link and ld64.lld run. The opposite edit has the same root
/// cause (seed 4019, x86_64 opcode fixups): adding a dead helper's weak
/// reference to a `-lp` symbol when nothing else names libp gives the fresh
/// link and ld64.lld `LC_LOAD_WEAK_DYLIB libp`, the patch a strong
/// `LC_LOAD_DYLIB`. Neighbour of the repaired
/// audit29_nonelf::incremental_patch_recomputes_weak_import_after_a_dead_strong_reference_is_removed
/// and audit30_nonelf::incremental_patch_drops_an_import_only_dead_code_references:
/// the patch does not recompute load commands of re-exported sub-libraries
/// that only dead references named (`crates/bald-macho-incr/src/patch.rs`
/// / `crates/bald-macho-incr-linkedit`).
#[test]
fn macho_incremental_patch_drops_a_reexported_library_only_dead_code_named() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = macho_sdk(&t);
    let targets = "[ arm64-macos, x86_64-macos ]";
    let lib = root.join("usr/lib");
    std::fs::write(
        lib.join("libouter.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libouter.dylib'\n\
             reexported-libraries:\n  - targets: {targets}\n    libraries: [ '/usr/lib/libinner.dylib' ]\n\
             exports:\n  - targets: {targets}\n    symbols: [ _of ]\n...\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lib.join("libinner.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libinner.dylib'\n\
             exports:\n  - targets: {targets}\n    symbols: [ _ifn ]\n...\n"
        ),
    )
    .unwrap();
    let target = ["clang", "-target", "arm64-apple-macos11"];
    let main = t.compile(&target, "main.c", "int main(void) { return 0; }\n", &["-O1"]);
    let helper_source = |body: &str| {
        format!("{body}int unused(void) {{ return {}; }}\n", if body.is_empty() { "0" } else { "(int)(long)ifn" })
    };
    let link = |linker: &Path, out: &Path, cache: Option<&Path>, helper: &Path| {
        let mut command = Command::new(linker);
        match cache {
            Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
            None => command.env("BALD_CACHE", "0"),
        };
        let output = command
            .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
            .arg(&root)
            .args(["-lSystem", "-louter", "-dead_strip", "-o"])
            .arg(out)
            .arg(&main)
            .arg(helper)
            .output()
            .unwrap();
        assert_success(&output, "link");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let bald = bald_executable();
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let helper = t.compile(
        &target,
        "helper.c",
        &helper_source("extern int ifn(void) __attribute__((weak_import));\n"),
        &["-O1"],
    );
    link(&bald, &cached, Some(&cache), &helper);
    let inner = (true, "/usr/lib/libinner.dylib".to_owned());
    assert!(macho_dylib_loads(&cached).contains(&inner), "the dead weak reference loads libinner weakly");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let retained_source = helper_source("extern int ifn(void) __attribute__((weak_import));\n")
        .replace("(int)(long)ifn", "(int)(long)ifn + 1");
    let helper = t.compile(&target, "helper.c", &retained_source, &["-O1"]);
    let retained_stats = link(&bald, &cached, Some(&cache), &helper);
    eprintln!("retained dead weak reference: {}", retained_stats.trim());
    assert!(macho_dylib_loads(&cached).contains(&inner), "retained dead declaration must keep a weak load");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let helper = t.compile(&target, "helper.c", &helper_source(""), &["-O1"]);
    let stats = link(&bald, &cached, Some(&cache), &helper);
    let fresh = t.path("fresh");
    link(&bald, &fresh, None, &helper);
    let want = macho_dylib_loads(&fresh);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if reference.is_file() {
        let out = t.path("reference");
        link(&reference, &out, None, &helper);
        assert_eq!(macho_dylib_loads(&out), want, "ld64.lld 23 and bald's full link agree");
    }
    assert!(!want.iter().any(|(_, name)| name.ends_with("libinner.dylib")), "no load of libinner after the edit");
    assert_eq!(macho_dylib_loads(&cached), want, "patched dylib load commands ({})", stats.trim());
    eprintln!("removed dead weak reference: {}", stats.trim());
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let helper = t.compile(
        &target,
        "helper.c",
        &helper_source("extern int ifn(void) __attribute__((weak_import));\n"),
        &["-O1"],
    );
    let stats = link(&bald, &cached, Some(&cache), &helper);
    link(&bald, &fresh, None, &helper);
    assert!(macho_dylib_loads(&fresh).contains(&inner));
    assert_eq!(macho_dylib_loads(&cached), macho_dylib_loads(&fresh), "re-added dead weak reference: {stats}");
    if reference.is_file() {
        let out = t.path("reference-readded");
        link(&reference, &out, None, &helper);
        assert_eq!(macho_dylib_loads(&out), macho_dylib_loads(&fresh));
    }
    eprintln!("re-added dead weak reference: {}", stats.trim());
}
