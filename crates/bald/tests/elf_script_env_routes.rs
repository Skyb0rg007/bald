//! Script expressions evaluated through different environments observe the
//! same command-line facts as the layout environment does.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_script::{symbol_value, system_ld};
use std::path::{Path, PathBuf};
use std::process::Command;

const OBJECT: &str = ".globl _start\n_start: ret\n.data\n.quad 1\n";

fn link(linker: &Path, t: &TestDir, name: &str, script: &str, args: &[&str]) -> PathBuf {
    let script_path = t.path(&format!("{name}.t"));
    std::fs::write(&script_path, script).unwrap();
    let out = t.path(name);
    let output = Command::new(linker)
        .env("BALD_CACHE", "off")
        .arg("-T")
        .arg(&script_path)
        .args(args)
        .args(&t.objects)
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}: {}",
        linker.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    out
}

/// MEMORY is evaluated before layout, yet GNU ld's SEGMENT_START there
/// already reads `-Ttext-segment`, as a later SECTIONS read does.
#[test]
fn memory_origins_read_command_line_segment_starts() {
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let script = "MEMORY { ram (rwx) : ORIGIN = SEGMENT_START(\"text-segment\", 0x10000), \
                  LENGTH = 1M }\n\
                  origin = ORIGIN(ram);\n\
                  SECTIONS { .text : { *(.text) } > ram .data : { *(.data) } > ram\n\
                  start = SEGMENT_START(\"text-segment\", 0x10000); }\n";
    let bald = bald_test_support_base::bald_executable();
    for (name, args, want) in [
        ("defaults", &[][..], 0x10000),
        ("given", &["-Ttext-segment=0x400000"][..], 0x400000),
    ] {
        let image = link(Path::new(&bald), &t, name, script, args);
        for symbol in ["origin", "start", "_start"] {
            assert_eq!(symbol_value(&image, symbol), Some(want), "{name} {symbol}");
        }
        if let Some(ld) = system_ld() {
            let reference = link(Path::new(ld), &t, &format!("{name}-gnu"), script, args);
            for symbol in ["origin", "start", "_start"] {
                assert_eq!(
                    symbol_value(&reference, symbol),
                    Some(want),
                    "GNU {name} {symbol}"
                );
            }
        }
    }
}

/// The early division check must not see a zero that the command line
/// replaces: GNU ld divides by the `-Ttext-segment` base.
#[test]
fn early_division_checks_read_command_line_segment_starts() {
    let mut t = TestDir::new();
    t.compile("a.s", OBJECT, &[]);
    let script = "SECTIONS { . = SEGMENT_START(\"text-segment\", 0x10000);\n\
                  .text : { *(.text) } .data : { *(.data) } }\n\
                  ratio = 0x800000 / SEGMENT_START(\"text-segment\", 0);\n";
    let args = ["-Ttext-segment=0x400000"];
    let bald = bald_test_support_base::bald_executable();
    let image = link(Path::new(&bald), &t, "bald", script, &args);
    let ratio = symbol_value(&image, "ratio");
    if let Some(ld) = system_ld() {
        let reference = link(Path::new(ld), &t, "gnu", script, &args);
        assert_eq!(ratio, symbol_value(&reference, "ratio"));
    }
    assert_eq!(symbol_value(&image, "_start"), Some(0x400000));
    // Without the option the script's own zero still fails, as in GNU ld.
    std::fs::write(t.path("default.t"), script).unwrap();
    let output = Command::new(&bald)
        .env("BALD_CACHE", "off")
        .arg("-T")
        .arg(t.path("default.t"))
        .args(&t.objects)
        .arg("-o")
        .arg(t.path("default"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("division by zero"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
