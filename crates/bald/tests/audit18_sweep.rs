//! Round-18 sweep of the three newest repairs (LLD backward archive
//! references in shared links, MinGW `--Xlink` values through the ordinary
//! parsers, resolved IDs after default-version alias insertion) and the
//! regression re-fuzz of the round-14..17 harnesses against current main.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, run, stderr, tools};
use std::process::Command;

/// Severity: rejection. Input: compiler-generated (clang MinGW objects
/// linked by ld.lld's MinGW driver, with extra lld-link arguments kept in a
/// response file and handed over as `-Wl,--Xlink=@extra.rsp`).
/// LLD 23's MinGW driver appends each `--Xlink` value verbatim to the
/// lld-link command line, and lld-link expands `@file` response files on
/// that command line like any other: `--Xlink=@extra.rsp`, where the file
/// holds `extra.o`, links `extra.o`. bald's repair (ad8816b57) sends every
/// `--Xlink` value that is no option to the input list as a file name, so
/// `@extra.rsp` is opened as a file called `@extra.rsp` and the link fails
/// with "cannot open @extra.rsp" (`crates/bald-args-parser/src/lib.rs`,
/// the `xlink_options` loop), although bald expands `@extra.rsp` given to
/// lld-link directly.
#[test]
fn xlink_response_file_is_expanded_like_an_lld_link_argument() {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return;
    }
    let t = P::new();
    for (name, source) in
        [("m.c", "int e3(void);\nint e1(void) { return e3(); }\n"), ("extra.c", "int e3(void) { return 3; }\n")]
    {
        std::fs::write(t.path(name), source).unwrap();
        run(Command::new("clang")
            .args(["--target=x86_64-w64-mingw32", "-O1", "-c", name, "-o"])
            .arg(name.replace(".c", ".o"))
            .current_dir(t.dir.path()));
    }
    std::fs::write(t.path("extra.rsp"), "extra.o\n").unwrap();
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let [reference, bald] = [reference_lld_path(Flavor::LdLld), link].map(|program| {
        Command::new(program)
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["-m", "i386pep", "-e", "e1", "-o", "x.exe", "m.o", "--Xlink=@extra.rsp"])
            .output()
            .unwrap()
    });
    assert!(reference.status.success(), "reference: {}", stderr(&reference));
    assert!(bald.status.success(), "bald does not expand the --Xlink response file: {}", stderr(&bald));
}

/// A changed response option must invalidate a warm native PE link with identical argv.
#[test]
fn xlink_response_option_changes_invalidate_incremental_cache() {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("main.c"), "int e1(void) { return 0; }\n").unwrap();
    run(Command::new("clang")
        .args(["--target=x86_64-w64-mingw32", "-O1", "-c", "main.c", "-o", "main.o"])
        .current_dir(t.dir.path()));
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let cache = t.path("warm.cache");
    let header_subsystem = |name| {
        let bytes = std::fs::read(t.path(name)).unwrap();
        let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let field = pe + 4 + 20 + 68;
        u16::from_le_bytes(bytes[field..field + 2].try_into().unwrap())
    };
    // Repeating each state warms the cache; every candidate invocation below has identical argv.
    for (subsystem, expected) in [("console", 3), ("console", 3), ("windows", 2), ("windows", 2)] {
        std::fs::write(t.path("options.rsp"), format!("/subsystem:{subsystem}\n")).unwrap();
        let reference = Command::new(reference_lld_path(Flavor::LdLld))
            .args(["-m", "i386pep", "-e", "e1", "-o", "reference.exe", "main.o", "--Xlink=@options.rsp"])
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        assert!(reference.status.success(), "reference: {}", stderr(&reference));
        assert_eq!(header_subsystem("reference.exe"), expected, "reference {subsystem}");
        let bald = Command::new(&link)
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-m",
                "i386pep",
                "-e",
                "e1",
                "-o",
                "warm.exe",
                "main.o",
                "--Xlink=@options.rsp",
            ])
            .env("BALD_CACHE", &cache)
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        assert!(bald.status.success(), "cached {subsystem}: {}", stderr(&bald));
        assert!(t.path("warm.cache.pe-incr").is_file(), "native PE incremental state was not created");
        assert_eq!(header_subsystem("warm.exe"), expected, "cached {subsystem}: {}", stderr(&bald));
    }
}
