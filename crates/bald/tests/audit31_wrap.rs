//! Round-31 audit of `--wrap` in ELF and PE: GNU ld 2.44 and LLD 23
//! references for intra-object, archive, DSO, versioned, LTO, `-r` and
//! MinGW links: two MinGW ld.lld divergences and one GNU `gcc -flto`
//! `--as-needed` divergence.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, output_with_timeout, pe_command, run};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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

/// `clang --target=x86_64-w64-mingw32` driving `linker` (MinGW ld.lld).
fn mingw_clang(t: &P, linker: &Path, args: &[&str]) -> String {
    run(Command::new("clang")
        .current_dir(t.path(""))
        .arg("--target=x86_64-w64-mingw32")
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

/// Severity: rejection. Input: compiler-generated.
///
/// A MinGW DLL built with `clang -flto` and linked by ld.lld with
/// `--wrap=f`, where the bitcode defines `f` and its wrapper `__wrap_f`
/// (the shape of a mocking/instrumentation DLL) and nothing is marked
/// `dllexport`, so the MinGW driver auto-exports every definition. LLD 23
/// exports `__wrap_f`, `f` and `other`: its LTO keeps the wrapped names out
/// of IPO (LinkerRedefined), and the definitions LTO emits are still
/// `Defined` in the symbol table, which is what the auto-exporter walks. bald
/// passes the three wrap names to LTO as interposable, so the LTO object
/// defines them as weak externals (`.weak.__wrap_f.default.other`), and
/// `bald-pe-write-exports::add_all_symbols` only considers
/// `IMAGE_SYM_CLASS_EXTERNAL` definitions: `f` and `__wrap_f` are silently
/// missing from the export table and the import library, so a program
/// using them fails to link ("undefined symbol: __wrap_f"). The same holds
/// with `--export-all-symbols`, on i686, and for a bitcode `__wrap_f` with
/// a native `f` (then only `__wrap_f` is lost); without `--wrap` or without
/// LTO the exports agree. Likely crates: bald-pe-driver-lto (interposable
/// wrap names) / bald-pe-write-exports.
#[test]
fn lld_mingw_lto_wrapped_definitions_are_auto_exported() {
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
        t.path("a.c"),
        "int f(void) { return 1; }\nint __real_f(void);\n\
         int __wrap_f(void) { return 100 + __real_f(); }\nint other(void) { return 3; }\n",
    )
    .unwrap();
    mingw_clang(&t, &reference, &["-O2", "-flto", "-c", "a.c", "-o", "a.o"]);
    let link = |linker: &Path, out: &str| {
        mingw_clang(&t, linker, &["-shared", "-o", out, "a.o", "-Wl,--wrap=f"]);
        exports(&t.path(out))
    };
    let want = link(&reference, "ref.dll");
    assert_eq!(want, ["__wrap_f", "f", "other"], "LLD 23 auto-exports the wrapped LTO definitions");
    let got = link(&bald_ld_lld(&t), "bald.dll");
    assert_eq!(got, want, "bald's export table (LLD 23's)");
}

/// Severity: runtime. Input: compiler-generated.
///
/// cmocka-style test program for MinGW: `test.o` calls `f`, the mock
/// `__wrap_f` lives in `libmock.a` and the real `f` in `libreal.a`, each
/// member with a static constructor, linked by ld.lld `test.o -lmock -lreal
/// --wrap=f`. LLD's COFF driver reads `test.o`'s reference as plain `f`
/// while it loads the inputs, so `libreal.a(f.o)` is extracted first; the
/// `__wrap_f` demand is only added afterwards (`addWrappedSymbols`), which
/// extracts `libmock.a(w.o)` last. The members, their code and their
/// `.ctors` entries therefore come out real-then-mock, and MinGW runs
/// `.ctors` backwards: "w member" then "f member". bald renames the
/// object's undefined `f` to `__wrap_f` when it reads it (the GNU rule,
/// `bald-pe-driver-load` `wrapping` rewrite, applied to ld.lld/lld-link
/// too), so `libmock.a` supplies its member first and the constructors run
/// in the other order (the ELF ld.lld personality gets this right; GNU ld
/// itself extracts mock-then-real, as bald does in GNU mode).
#[test]
fn lld_mingw_wrap_extracts_the_real_member_before_the_wrapper_member() {
    if !has("clang") || !has("x86_64-w64-mingw32-gcc") || !has("x86_64-w64-mingw32-ar") {
        eprintln!("skipping: clang or the MinGW toolchain is unavailable");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let t = P::new();
    let sources = [
        ("u.c", "#include <stdio.h>\nint f(void);\nint main(void) { printf(\"%d\\n\", f()); return 0; }\n"),
        (
            "f.c",
            "#include <stdio.h>\nint f(void) { return 1; }\n\
             __attribute__((constructor)) static void c(void) { puts(\"f member\"); }\n",
        ),
        (
            "w.c",
            "#include <stdio.h>\nint __real_f(void);\nint __wrap_f(void) { return 100 + __real_f(); }\n\
             __attribute__((constructor)) static void c(void) { puts(\"w member\"); }\n",
        ),
    ];
    for (name, source) in sources {
        std::fs::write(t.path(name), source).unwrap();
        run(Command::new("x86_64-w64-mingw32-gcc").current_dir(t.path("")).args(["-O0", "-c", name]));
    }
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.path("")).args(["rc", "libmock.a", "w.o"]));
    run(Command::new("x86_64-w64-mingw32-ar").current_dir(t.path("")).args(["rc", "libreal.a", "f.o"]));
    let link = |linker: &Path, out: &str| -> Option<String> {
        mingw_clang(&t, linker, &["-o", out, "u.o", "-L.", "-lmock", "-lreal", "-Wl,--wrap=f"]);
        let mut command = pe_command(&t.path(out))?;
        let (output, timed_out) = output_with_timeout(&mut command, Duration::from_secs(60));
        assert!(!timed_out, "{out} timed out");
        Some(String::from_utf8_lossy(&output.stdout).replace('\r', ""))
    };
    let Some(want) = link(&reference, "ref.exe") else {
        eprintln!("skipping: cannot run PE programs");
        return;
    };
    assert_eq!(want, "w member\nf member\n101\n", "LLD 23 extracts the real member first");
    let got = link(&bald_ld_lld(&t), "bald.exe").unwrap();
    assert_eq!(got, want, "constructor order of the extracted members (bald vs LLD 23)");
}

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

/// A `-B` directory whose `ld`/`ld.bfd` run `linker`.
fn gnu_dir(t: &P, name: &str, linker: &Path) -> PathBuf {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["ld", "ld.bfd"] {
        std::os::unix::fs::symlink(linker, dir.join(file)).unwrap();
    }
    dir
}

/// Severity: runtime. Input: compiler-generated.
///
/// `gcc -flto` program (`main.o` calls `f`, `a.o` defines it, both IR)
/// linked with Ubuntu's default `--as-needed` against `libw.so`, a wrapper
/// library defining `__wrap_f` (with a constructor), and `--wrap=f`. GNU ld
/// enters the IR symbols through the wrapped lookup while the plugin claims
/// them, so `main.o`'s undefined `f` becomes `__wrap_f`, which `libw.so`
/// defines: the library is needed (NEEDED libw.so, "libw ctor" runs) even
/// though GCC's LTO later binds the call to `f` directly. bald's GNU
/// personality keeps an `--as-needed` library for an IR reference LTO later
/// drops (the same link without `--wrap` and an IR call to a `libw.so`
/// function agrees with GNU), but does not apply the `--wrap` rename to the
/// IR references for that decision, so `libw.so` is dropped and its
/// constructor never runs. A native `main.o` agrees (it really calls
/// `__wrap_f`). Likely crates: bald-layout-dyn-select (GNU as-needed
/// selection) / bald-lto-symbols (IR undefined names without the F2230-style
/// wrap rename).
#[test]
fn gnu_lto_wrapped_ir_reference_keeps_the_as_needed_wrapper_library() {
    if !has("gcc") || !gnu_ld().is_file() {
        eprintln!("skipping: gcc or GNU ld 2.44 unavailable");
        return;
    }
    let t = P::new();
    let sources = [
        ("m.c", "#include <stdio.h>\nint f(void);\nint main(void) { printf(\"%d\\n\", f()); return 0; }\n"),
        ("a.c", "int f(void) { return 1; }\n"),
        (
            "w.c",
            "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"libw ctor\"); }\n\
             int __wrap_f(void) { return 100; }\n",
        ),
    ];
    for (name, source) in sources {
        std::fs::write(t.path(name), source).unwrap();
    }
    let gcc = |args: &[&str]| run(Command::new("gcc").current_dir(t.path("")).args(args).env("BALD_CACHE", "0"));
    gcc(&["-O2", "-flto", "-c", "m.c", "a.c"]);
    gcc(&["-fPIC", "-shared", "-o", "libw.so", "w.c"]);
    let reference = gnu_dir(&t, "ref-bin", &gnu_ld());
    let bald = gnu_dir(&t, "bald-bin", &bald_executable());
    let link = |dir: &Path, out: &str| {
        gcc(&[
            &format!("-B{}", dir.display()),
            "-fuse-ld=bfd",
            "-O2",
            "-flto",
            "-o",
            out,
            "m.o",
            "a.o",
            "-L.",
            "-Wl,--as-needed",
            "-lw",
            "-Wl,--wrap=f",
            "-Wl,-rpath,$ORIGIN",
        ]);
        let needed = run(Command::new("readelf").arg("-dW").arg(t.path(out)))
            .lines()
            .any(|line| line.contains("(NEEDED)") && line.contains("[libw.so]"));
        let stdout = run(&mut Command::new(t.path(out)));
        (needed, stdout)
    };
    let want = link(&reference, "ref");
    assert_eq!(want, (true, "libw ctor\n1\n".to_owned()), "GNU ld 2.44 keeps the wrapper library");
    let got = link(&bald, "out");
    assert_eq!(got, want, "(NEEDED libw.so, program output) with bald vs GNU ld 2.44");
}
