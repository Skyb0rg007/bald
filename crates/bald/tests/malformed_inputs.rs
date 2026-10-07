//! Malformed Mach-O and COFF inputs found by `scripts/fuzz-link-inputs.py`:
//! each must end in a malformed-input error, never a panic or a signal.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fuzz")
        .join(name)
}

fn assert_rejected(out: &Output, expected: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "bald did not fail cleanly: status={:?}\nstderr={stderr}",
        out.status
    );
    assert!(
        stderr.contains("error[malformed-input]") && stderr.contains(expected),
        "expected a malformed-input error mentioning {expected:?}:\n{stderr}"
    );
}

/// A defined symbol whose value lies before its section's address: every
/// output address is `placement + value - section.addr`, which wrapped.
#[test]
fn mach_o_symbol_outside_its_section_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (arch, object) in [
        ("arm64", "macho-arm64-symbol-outside-section.o"),
        ("x86_64", "macho-x86_64-symbol-outside-section.o"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .args(["-dylib", "-undefined", "dynamic_lookup", "-o"])
            .arg(dir.path().join(format!("{arch}.dylib")))
            .arg(fixture(object))
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_rejected(&out, "is outside its section");
    }
}

/// A `.debug$S` relocation naming a symbol past the table: the debug-info
/// garbage collector indexed the symbol table with it.
#[test]
fn coff_debug_relocation_past_the_symbol_table_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let objects = (0..4).map(|i| fixture(&format!("coff-arm64-debug-relocation/{i}.obj")));
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "main", "-o"])
        .arg(dir.path().join("out.exe"))
        .args(objects)
        .arg("/debug:full")
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_rejected(&out, "debug relocation names symbol");
}
