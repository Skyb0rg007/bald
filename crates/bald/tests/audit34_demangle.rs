#![cfg(target_os = "linux")]
//! Audit 34: how linker output uses demangled names, against GNU ld 2.42.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-demangle-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run(command: &mut Command) -> Output {
    command.output().unwrap_or_else(|error| panic!("{command:?}: {error}"))
}

fn ok(command: &mut Command) -> Output {
    let out = run(command);
    assert!(out.status.success(), "{command:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Severity: wrong-output (`--cref`). Status: fixed in bald-demangle
/// (checked by crates/bald-demangle/tests/audit34.rs; this end-to-end test
/// failed as expected against a binary built without the fix).
/// Reference: GNU ld lists a versioned shared-library definition under
/// both `foo(int)@@V1` and `foo(int)@V1`: `bfd_demangle` cuts the name at
/// `@`, demangles `_Z3fooi` and appends the version again.
/// Repro: `g++ -shared` a library exporting `foo(int)` under `V1`, then
/// `bald -o a m.o libl.so --cref -e main` printed `_Z3fooi@@V1` and
/// `_Z3fooi@V1`.
/// Offending function: `bald_demangle::gnu` (crates/bald-demangle/src/lib.rs),
/// called from crates/bald-elf-cross-reference/src/lib.rs.
#[test]
fn cref_demangles_versioned_aliases() {
    if !have("g++") {
        eprintln!("skipping: no g++");
        return;
    }
    let dir = scratch("cref");
    let lib = write(&dir, "lib.cpp", "int foo(int x) { return x; }\n");
    let map = write(&dir, "v.map", "V1 { global: extern \"C++\" { \"foo(int)\"; }; local: *; };\n");
    let so = dir.join("libl.so");
    ok(Command::new("g++")
        .args(["-fPIC", "-shared"])
        .arg(&lib)
        .arg(format!("-Wl,--version-script={}", map.display()))
        .arg("-o")
        .arg(&so));
    let main = write(&dir, "m.cpp", "int foo(int);\nint main() { return foo(1); }\n");
    let obj = dir.join("m.o");
    ok(Command::new("g++").arg("-c").arg(&main).arg("-o").arg(&obj));
    let out = run(Command::new(bald_executable())
        .arg("-o")
        .arg(dir.join("a.out"))
        .arg(&obj)
        .arg(&so)
        .args(["--cref", "-e", "main"]));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("foo(int)@@V1") && text.contains("foo(int)@V1"), "cref:\n{text}");
    assert!(!text.contains("_Z3fooi@"), "cref kept mangled versioned names:\n{text}");
}

/// Severity: wrong-output (diagnostics). Status: failing.
/// Reference: GNU ld (`x86_64-w64-mingw32-ld`, demangling by default)
/// reports `undefined reference to `missing(int)'`; for i386 PE it also
/// drops the target's `_` leading character before demangling
/// (`bfd_demangle` skips `bfd_get_symbol_leading_char`).
/// Repro: a MinGW object calling an undefined `int missing(int)` linked by
/// `bald -m i386pep` reports `undefined symbol `_Z7missingi``, and by
/// `bald -m i386pe` `undefined symbol `__Z7missingi``: PE diagnostics never
/// demangle.
/// Offending functions: the PE undefined-symbol diagnostics
/// (crates/bald-pe-unresolved/src/lib.rs, crates/bald-pe-resolve-target/src/lib.rs, ...).
#[test]
fn pe_gnu_undefined_references_are_demangled() {
    let source = "int missing(int);\nextern \"C\" int mainCRTStartup() { return missing(42); }\n";
    for (compiler, emulation, entry) in
        [("x86_64-w64-mingw32-g++", "i386pep", "mainCRTStartup"), ("i686-w64-mingw32-g++", "i386pe", "_mainCRTStartup")]
    {
        let mut compile = if have(compiler) {
            Command::new(compiler)
        } else if have("clang++") {
            let mut command = Command::new("clang++");
            command.arg(if emulation == "i386pe" {
                "--target=i686-w64-windows-gnu"
            } else {
                "--target=x86_64-w64-windows-gnu"
            });
            command
        } else {
            eprintln!("skipping: no {compiler} or clang++");
            continue;
        };
        let dir = scratch(emulation);
        let cpp = write(&dir, "m.cpp", source);
        let obj = dir.join("m.o");
        ok(compile.arg("-c").arg(&cpp).arg("-o").arg(&obj));
        let out = run(Command::new(bald_executable())
            .args(["-m", emulation, "-e", entry, "-o"])
            .arg(dir.join("a.exe"))
            .arg(&obj));
        assert!(!out.status.success(), "{emulation}: an undefined symbol linked");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("missing(int)"), "{emulation}: undefined C++ symbol not demangled:\n{text}");
    }
}
