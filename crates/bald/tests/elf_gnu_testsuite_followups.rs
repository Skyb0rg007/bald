#![cfg(target_os = "linux")]
//! Splits from running GNU ld's own testsuite against bald
//! (`scripts/difftest-gnu-ld-testsuite.py`), each checked against GNU ld.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn assemble(t: &TestDir, name: &str, source: &str) -> PathBuf {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    let object = t.path(&format!("{name}.o"));
    let out = Command::new("as")
        .arg(t.path(&format!("{name}.s")))
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    object
}

fn link(linker: &Path, t: &TestDir, args: &[&str]) -> Output {
    Command::new(linker)
        .current_dir(t.dir.path())
        .env("BALD_CACHE", "off")
        .args(args)
        .output()
        .unwrap()
}

fn linkers() -> [PathBuf; 2] {
    [PathBuf::from("ld"), bald_executable()]
}

/// A `-T` script, version script or dynamic list that is not where it is
/// named is looked for in the `-L` directories given before it, as GNU ld
/// does (its testsuite names nearly every script that way). Later `-L`
/// options do not count.
#[test]
fn named_scripts_are_found_in_earlier_search_directories() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, "a", ".globl _start\n_start: ret\n.globl f\nf: ret\n");
    std::fs::create_dir(t.path("sub")).unwrap();
    std::fs::write(
        t.path("sub/s.t"),
        "SECTIONS { .text 0x400000 : { *(.text) } }\n",
    )
    .unwrap();
    std::fs::write(t.path("sub/v.map"), "{ global: f; local: *; };\n").unwrap();
    std::fs::write(t.path("sub/d.list"), "{ f; };\n").unwrap();
    let object = object.to_str().unwrap();
    for linker in linkers() {
        let out = link(&linker, &t, &["-Lsub", "-T", "s.t", object, "-o", "exe"]);
        assert!(out.status.success(), "{linker:?}: {out:?}");
        let out = link(
            &linker,
            &t,
            &[
                "-shared",
                "-Lsub",
                "--version-script",
                "v.map",
                "--dynamic-list=d.list",
                object,
                "-o",
                "lib.so",
            ],
        );
        assert!(out.status.success(), "{linker:?}: {out:?}");
        let out = link(&linker, &t, &["-T", "s.t", "-Lsub", object, "-o", "late"]);
        assert!(!out.status.success(), "{linker:?}: a later -L was searched");
    }
}

/// `zlib-gabi` is GNU ld's name for the SHF_COMPRESSED format `zlib` makes.
#[test]
fn zlib_gabi_compresses_like_zlib() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let object = assemble(
        &t,
        "debug",
        ".globl _start\n_start: ret\n.section .debug_info,\"\",@progbits\n.fill 4096,1,0x41\n",
    );
    let object = object.to_str().unwrap();
    for mode in ["zlib", "zlib-gabi"] {
        let out = link(
            &bald_executable(),
            &t,
            &[
                &format!("--compress-debug-sections={mode}"),
                object,
                "-o",
                mode,
            ],
        );
        assert!(out.status.success(), "{mode}: {out:?}");
    }
    // name, type, address, offset, size, entsize, then the flags.
    let sections = readelf_stdout(&["-SW"], &t.path("zlib"));
    let row = sections
        .lines()
        .find(|l| l.contains(".debug_info"))
        .unwrap();
    let flags = row
        .split(']')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .nth(6)
        .unwrap();
    assert!(flags.contains('C'), "{row}");
    assert_eq!(
        std::fs::read(t.path("zlib")).unwrap(),
        std::fs::read(t.path("zlib-gabi")).unwrap()
    );
}

/// A symbol whose section ends up empty and removed moves to a nearby
/// section, as GNU ld moves it; with none below its address it took none
/// and was written as undefined, value and all.
#[test]
fn symbols_of_a_removed_lowest_section_stay_defined() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let object = assemble(
        &t,
        "empty",
        ".text\n.globl _start\n_start:\n.data\n.quad 1\n",
    );
    let object = object.to_str().unwrap();
    for linker in linkers() {
        let out = link(
            &linker,
            &t,
            &["--section-start=.data=0x900000", object, "-o", "exe"],
        );
        assert!(out.status.success(), "{linker:?}: {out:?}");
        let symbols = readelf_stdout(&["-sW"], &t.path("exe"));
        let row = symbols.lines().find(|l| l.ends_with(" _start")).unwrap();
        assert_ne!(
            row.split_whitespace().nth(6),
            Some("UND"),
            "{linker:?}: {row}"
        );
    }
}

/// GNU ld's lexer keeps `-` in a name where a statement starts, so these
/// assign `a-b`; only in an expression is `-` subtraction.
#[test]
fn hyphenated_names_assign_where_a_statement_starts() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, "a", ".globl _start\n_start: ret\n");
    let object = object.to_str().unwrap();
    for script in [
        "SECTIONS { .text : { *(.text) } } a-b = 7;",
        "SECTIONS { .text : { a-b = .; *(.text) } }",
        "SECTIONS { a-b = 7; .text : { *(.text) } }",
    ] {
        std::fs::write(t.path("s.t"), script).unwrap();
        let mut values = Vec::new();
        for linker in linkers() {
            let out = link(&linker, &t, &["-T", "s.t", object, "-o", "exe"]);
            assert!(out.status.success(), "{linker:?} {script}: {out:?}");
            let symbols = readelf_stdout(&["-sW"], &t.path("exe"));
            let row = symbols
                .lines()
                .find(|l| l.ends_with(" a-b"))
                .map(str::to_owned);
            values.push(row.map(|r| r.split_whitespace().nth(1).unwrap().to_string()));
        }
        assert!(values[0].is_some(), "{script}");
        assert_eq!(values[0], values[1], "{script}");
    }
}

/// `-P` takes its library joined as well: `-Paudit.so` is `--depaudit`.
#[test]
fn joined_short_depaudit_names_its_library() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, "f", ".globl f\nf: ret\n");
    let object = object.to_str().unwrap();
    for linker in linkers() {
        let out = link(
            &linker,
            &t,
            &["-shared", "-Paudit.so", object, "-o", "lib.so"],
        );
        assert!(out.status.success(), "{linker:?}: {out:?}");
        let dynamic = readelf_stdout(&["-dW"], &t.path("lib.so"));
        assert!(
            dynamic.contains("Dependency audit library: [audit.so]"),
            "{linker:?}: {dynamic}"
        );
    }
}
