#![cfg(target_os = "linux")]
//! GNU ld's i386 import library names its descriptor `__head_<dll>` (the
//! leading underscore goes first) and, with `--compat-implib`, the C-level
//! `___imp_<name>` pointers. bald wrote `_head__<dll>`, which a DLL linking
//! the library with --export-all-symbols then exported as junk, and
//! `___imp__<name>` unless --leading-underscore restated i386's default.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn i386_import_library_symbols_follow_gnu_ld() {
    if !available("i686-w64-mingw32-gcc") || !available("nm") {
        eprintln!("skipping: i686 MinGW compiler required");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("d.c"), "int dv = 1;\nint ca(int a) { return a; }\n").unwrap();
    output_ok(Command::new("i686-w64-mingw32-gcc").current_dir(t.dir.path()).args(["-c", "d.c", "-o", "d.o"]), "gcc");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["--personality=gnu", "-m", "i386pe", "--shared", "-e", "_ca", "d.o", "-o", "d.dll"])
            .args(["--out-implib", "libd.a", "--compat-implib"]),
        "bald",
    );
    let nm = output_ok(Command::new("nm").arg(t.path("libd.a")), "nm");
    let symbols = String::from_utf8_lossy(&nm.stdout);
    for name in [" __head_d_dll", " ___imp_ca", " ___imp_dv"] {
        assert!(symbols.lines().any(|line| line.ends_with(name)), "{name}:\n{symbols}");
    }
    assert!(!symbols.contains("_head__d_dll") && !symbols.contains("___imp__"), "{symbols}");
}
