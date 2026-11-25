//! Round-36 COFF (lld-link, MinGW ld.lld) and Wasm native/bitcode mixing
//! fuzzing with extended generators: divergences from LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, pe_command, run};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A directory holding a symlink named `name` to bald.
fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compile `source` (written to `name`) with clang++ for `target`.
fn cxx(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang++")
        .arg(format!("--target={target}"))
        .args(["-std=c++17", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Exit code of a PE image under Wine (`None` when Wine is unavailable).
fn exit_code(image: &Path) -> Option<Option<i32>> {
    Some(pe_command(image)?.output().unwrap().status.code())
}

fn link_mingw(linker: &Path, image: &Path, inputs: &[&Path]) -> Output {
    Command::new(linker)
        .args(["-m", "i386pep", "--entry", "mainCRTStartup", "--subsystem", "console"])
        .args(inputs)
        .arg("-o")
        .arg(image)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
}

/// Severity: rejection. Input: compiler-generated (clang++ `-O0`/`-O1` for
/// `x86_64-w64-mingw32` and `x86_64-pc-windows-msvc`: a native object and an
/// `-flto` object that both use one header inline function and both read an
/// `extern int counter;` (MinGW codegen adds a `.refptr.counter` COMDAT) or
/// use the same `double` literal (MSVC codegen adds a `__real@<bits>`
/// COMDAT); found by the round-36 COFF mixing fuzzer, MinGW seeds 10011,
/// 10018, 10075, 10132 (`extern thread_local` objects with dynamic
/// initialisation, `.refptr._ZTH2e1`), and reduced by hand).
/// LLD 23 selects COFF COMDATs against the objects LTO actually produces, so
/// the codegen-only `.refptr.counter` / `__real@...` sections of the native
/// object and of the LTO object are ordinary `IMAGE_COMDAT_SELECT_ANY`
/// duplicates; every order links (exit 17 / 7). Once a shared inline COMDAT
/// makes bald run its pre-codegen native/IR COMDAT selection
/// (`bald-pe-driver-lto/src/comdat.rs`), the selection also decides these
/// sections between the native object and the per-module *probe* codegen,
/// which the final LTO object does not follow: with the native object first
/// bald refuses `duplicate symbol .refptr.counter defined in a.o and
/// <x.exe.lto.obj>` (MSVC: `duplicate symbol __real@4005bf0995aaf790`);
/// with the bitcode first, and `counter` defined in another bitcode module
/// so the merged LTO object needs no `.refptr`, bald discards the native
/// copy and fails with `undefined symbol .refptr.counter`. Without the
/// shared inline function bald links all of these. Likely
/// `crates/bald-pe-driver-lto/src/comdat.rs` / `crates/bald-pe-comdat`
/// (COMDATs absent from the IR symbol table are not the probe's to keep or
/// reject).
#[test]
fn lld_lto_codegen_only_comdats_shared_with_a_native_object_link() {
    if !has("clang++") || !has("llvm-dlltool") {
        eprintln!("skipping: clang++ or llvm-dlltool missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !ld_lld.is_file() || !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();

    // MinGW: `.refptr.counter`.
    let mingw = "x86_64-w64-mingw32";
    let user = |get: &str| {
        format!(
            "extern int counter;\ninline int helper() {{ return 1; }}\nint {get}() {{ return counter + helper(); }}\n"
        )
    };
    let a = cxx(&t, mingw, "a.cpp", &user("get_a"), &["-O0"]);
    let b = cxx(&t, mingw, "b.cpp", &user("get_b"), &["-O0", "-flto"]);
    let main = "int get_a(); int get_b();\nint counter = 5;\n\
                extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
                extern \"C\" void mainCRTStartup() { ExitProcess(get_a() + get_b() + 5); }\n";
    let m = cxx(&t, mingw, "m.cpp", main, &["-O0"]);
    let ml = cxx(&t, mingw, "ml.cpp", main, &["-O0", "-flto"]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let bald = bald_as(&t, "ld.lld");
    for (label, inputs) in
        [("native first", [m.as_path(), &a, &b, &kernel32]), ("bitcode first", [ml.as_path(), &b, &a, &kernel32])]
    {
        let mut codes = Vec::new();
        for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("mingw-{}-{who}.exe", label.replace(' ', "-")));
            let output = link_mingw(linker, &image, &inputs);
            assert!(
                output.status.success(),
                "MinGW {label}: {who} refuses a .refptr COMDAT shared by native and LTO code: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            codes.push(exit_code(&image));
        }
        assert_eq!(codes[1], codes[0], "MinGW {label}: same exit code");
    }

    // MSVC: `__real@4005bf0995aaf790`.
    let msvc = "x86_64-pc-windows-msvc";
    let user = |get: &str| {
        format!(
            "inline int helper() {{ return 1; }}\n\
             double {get}(double x) {{ return x * 2.71828 + helper(); }}\n"
        )
    };
    let a = cxx(&t, msvc, "fa.cpp", &user("get_a"), &["-O0"]);
    let b = cxx(&t, msvc, "fb.cpp", &user("get_b"), &["-O0", "-flto"]);
    let m = cxx(
        &t,
        msvc,
        "fm.cpp",
        "double get_a(double); double get_b(double);\n\
         extern \"C\" int _fltused = 0;\n\
         extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         extern \"C\" void mainCRTStartup() { ExitProcess((unsigned)(get_a(1.0) + get_b(1.0))); }\n",
        &["-O1"],
    );
    let bald = bald_as(&t, "lld-link");
    let mut codes = Vec::new();
    for (linker, who) in [(&lld_link, "ref"), (&bald, "bald")] {
        let image = t.path(&format!("msvc-{who}.exe"));
        let output = Command::new(linker)
            .args(["/nologo", "/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args([&m, &a, &b, &kernel32])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "MSVC: {who} refuses a __real@ COMDAT shared by native and LTO code: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        codes.push(exit_code(&image));
    }
    assert_eq!(codes[1], codes[0], "MSVC: same exit code");
}

/// Severity: rejection. Input: compiler-generated (clang C for
/// `x86_64-pc-windows-msvc`: a hook with a weak default,
/// `__attribute__((weak)) int hook(void) { return N; }` next to a
/// `int (*volatile refN)(void) = hook;` user, in three translation units
/// `h0.c h3.c h2.c`, `h3` built with `-flto` (or `-flto=thin`), and a strong
/// override `int hook(void) { return 4; }` in an `-flto` unit `h4.c` linked
/// last; found by the round-36 COFF mixing fuzzer, arm64 seed 12095 (weak
/// `const char *` data defaults, a `/DEF` DLL link), reduced by hand).
/// lld-link 23 rejects two *native* weak definitions with different
/// fallbacks and no strong definition (`duplicate symbol: hook`), but a
/// bitcode definition counts as a definition at its input position: once
/// `h3`'s IR weak definition is in the symbol table, `h2`'s weak external
/// meets a defined symbol and is no duplicate, so the link succeeds and the
/// override runs (exit 44). (MinGW mode allows duplicate weak definitions
/// and is unaffected.) bald
/// refuses `duplicate symbol: hook >>> defined at h2.obj`: its emulation of
/// the rule (`crates/bald-pe-weak/src/duplicates.rs`, `definitions`) only
/// counts native strong definitions seen so far, and the LTO object that
/// replaces the bitcode inputs (holding the strong override) is not at
/// `h3`'s position. With the override native, or without any override,
/// bald links like LLD.
#[test]
fn lld_lto_bitcode_weak_definition_between_native_weak_defaults_is_no_duplicate() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let reference = reference_lld_path(Flavor::LldLink);
    if !reference.is_file() {
        eprintln!("skipping: no reference lld-link");
        return;
    }
    let t = P::new();
    let cc = |name: &str, source: &str, flags: &[&str]| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("obj");
        run(Command::new("clang")
            .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"])
            .args(flags)
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let main = cc(
        "hm.c",
        "int hook(void);\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(40 + hook()); }\n",
        &[],
    );
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let default = |i: u32, flags: &[&str], label: &str| {
        cc(
            &format!("h{i}{label}.c"),
            &format!("__attribute__((weak)) int hook(void) {{ return {i}; }}\nint (*volatile ref{i})(void) = hook;\n"),
            flags,
        )
    };
    let h0 = default(0, &[], "");
    let h2 = default(2, &[], "");
    let bald = bald_as(&t, "lld-link");
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let h3 = default(3, &[mode], &format!("-{label}"));
        let h4 = cc(&format!("h4-{label}.c"), "int hook(void) { return 4; }\n", &[mode]);
        let mut codes = Vec::new();
        for (linker, who) in [(&reference, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("{label}.{who}.exe"));
            let output = Command::new(linker)
                .args(["/nologo", "/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", image.display()))
                .args([&main, &h0, &h3, &h2, &h4, &kernel32])
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{mode}: {who} refuses native weak defaults around a bitcode one: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            codes.push(exit_code(&image));
        }
        if codes[0].is_some() {
            assert_eq!(codes[0], Some(Some(44)), "{mode}: LLD 23 runs the strong override");
        }
        assert_eq!(codes[1], codes[0], "{mode}: bald runs LLD 23's definition");
    }
}

/// Severity: rejection. Input: compiler-generated (clang++ for
/// `x86_64-pc-windows-msvc`, and for `x86_64-w64-mingw32`: a header with an
/// exported inline function, `__declspec(dllexport) inline int shared()`
/// (an exported class such as `struct __declspec(dllexport) Api { int v =
/// 1; };` does the same for MSVC), included by a native object compiled with `-ffunction-sections` (clang-cl
/// `/Gy`) that carries a weak default `extern "C" __attribute__((weak)) int
/// hook()`, and by an `-flto` (or `-flto=thin`) object with the strong
/// `hook` override; found by the round-36 COFF mixing fuzzer, msvc seeds
/// 10366 and 11229 on the binary that repaired the bitcode/bitcode case
/// (audit33_coffmix / audit34_nonelfregress), and reduced by hand).
/// clang names a weak default after the first definition of its module, so
/// both modules use `.weak.hook.default.?shared@@YAHXZ` (MinGW:
/// `.weak.hook.default._Z6sharedv`); with
/// `-ffunction-sections` the native fallback is a COMDAT section keyed by
/// that name. lld-link 23 resolves `hook` to the bitcode override and links
/// (exit 43); MinGW ld.lld too. bald
/// refuses: `duplicate COMDAT .weak.hook.default.?shared@@YAHXZ in w.o
/// and <lto-selection:0>`: the pre-codegen selection still pits the
/// native weak default's COMDAT against the probe codegen's (now strong)
/// definition named the same way. With the bitcode first, or the native
/// object built without `-ffunction-sections`, bald links. Likely
/// `crates/bald-pe-driver-lto/src/comdat.rs` / `weak.rs` (a native weak
/// default displaced by an IR strong definition is not dropped from the
/// COMDAT selection).
#[test]
fn lld_lto_strong_override_of_a_native_function_section_weak_default_links() {
    if !has("clang++") || !has("llvm-dlltool") {
        eprintln!("skipping: clang++ or llvm-dlltool missing");
        return;
    }
    let lld_link = reference_lld_path(Flavor::LldLink);
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !lld_link.is_file() || !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let header = "__declspec(dllexport) inline int shared() { return 2; }\n";
    let weak = format!("{header}extern \"C\" __attribute__((weak)) int hook() {{ return 1; }}\n");
    let strong = format!("{header}extern \"C\" int hook() {{ return 3; }}\n");
    let msvc = "x86_64-pc-windows-msvc";
    let main = cxx(
        &t,
        msvc,
        "m.cpp",
        "extern \"C\" int hook();\n\
         extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         extern \"C\" void mainCRTStartup() { ExitProcess(40 + hook()); }\n",
        &["-O1"],
    );
    let w = cxx(&t, msvc, "w.cpp", &weak, &["-O1", "-ffunction-sections"]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let mingw = "x86_64-w64-mingw32";
    let mingw_main = cxx(
        &t,
        mingw,
        "mm.cpp",
        "extern \"C\" int hook();\n\
         extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         extern \"C\" void mainCRTStartup() { ExitProcess(40 + hook()); }\n",
        &["-O1"],
    );
    let mingw_w = cxx(&t, mingw, "mw.cpp", &weak, &["-O1", "-ffunction-sections"]);
    let lld_link_bald = bald_as(&t, "lld-link");
    let ld_lld_bald = bald_as(&t, "ld.lld");
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let s = cxx(&t, msvc, &format!("s-{label}.cpp"), &strong, &["-O1", mode]);
        let mut codes = Vec::new();
        for (linker, who) in [(&lld_link, "ref"), (&lld_link_bald, "bald")] {
            let image = t.path(&format!("msvc-{label}.{who}.exe"));
            let output = Command::new(linker)
                .args(["/nologo", "/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", image.display()))
                .args([&main, &w, &s, &kernel32])
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "MSVC {mode}: {who} refuses a native function-section weak default beside a bitcode override: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            codes.push(exit_code(&image));
        }
        assert_eq!(codes[1], codes[0], "MSVC {mode}: bald runs LLD 23's definition");

        let s = cxx(&t, mingw, &format!("ms-{label}.cpp"), &strong, &["-O1", mode]);
        let mut codes = Vec::new();
        for (linker, who) in [(&ld_lld, "ref"), (&ld_lld_bald, "bald")] {
            let image = t.path(&format!("mingw-{label}.{who}.exe"));
            let output = link_mingw(linker, &image, &[&mingw_main, &mingw_w, &s, &kernel32]);
            assert!(
                output.status.success(),
                "MinGW {mode}: {who} refuses a native function-section weak default beside a bitcode override: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            codes.push(exit_code(&image));
        }
        assert_eq!(codes[1], codes[0], "MinGW {mode}: bald runs LLD 23's definition");
    }
}
