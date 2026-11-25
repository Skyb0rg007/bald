//! Round-18 sweep of the three newest repairs (LLD backward archive
//! references in shared links, MinGW `--Xlink` values through the ordinary
//! parsers, resolved IDs after default-version alias insertion) and the
//! regression re-fuzz of the round-14..17 harnesses against current main.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_dir, reference_lld_path};
use bald_test_support_pe::pe::{P, has, output_with_timeout, pe_command, run, stderr, tools};
use std::process::Command;
use std::time::Duration;

fn check_pe_runtime(t: &P, image: &str, expected: i32) {
    let Some(mut command) = pe_command(&t.path(image)) else {
        eprintln!("skipping run: no PE execution tool");
        return;
    };
    command.current_dir(t.dir.path()).env("WINEDLLOVERRIDES", "winedbg.exe=d");
    let (output, timeout) = output_with_timeout(&mut command, Duration::from_secs(120));
    assert!(!timeout, "{image} timed out");
    assert_eq!(output.status.code(), Some(expected), "{image}: {}", stderr(&output));
}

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

#[test]
fn mingw_generated_runtime_lists_allow_native_body_patches_and_response_changes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let mut previous = None;
    for (value, subsystem, patch) in
        [(11, "console", false), (11, "console", false), (42, "console", true), (42, "windows", false)]
    {
        if previous != Some(value) {
            std::fs::write(t.path("main.c"), format!("int start(void) {{ return {value}; }}\n")).unwrap();
            run(Command::new("clang")
                .args(["--target=x86_64-w64-mingw32", "-O1", "-c", "main.c", "-o", "main.o"])
                .current_dir(t.dir.path()));
            previous = Some(value);
        }
        std::fs::write(t.path("options.rsp"), format!("/subsystem:{subsystem}\n")).unwrap();
        let output = Command::new(&link)
            .current_dir(t.dir.path())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-m",
                "i386pep",
                "-e",
                "start",
                "-o",
                "warm.exe",
                "main.o",
                "--Xlink=@options.rsp",
            ])
            .env("BALD_CACHE", t.path("warm.cache"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(t.path("warm.cache.pe-incr").is_file(), "native state missing: {}", stderr(&output));
        if patch {
            assert!(stderr(&output).contains("patch-link"), "body edit did not patch: {}", stderr(&output));
        }
        let image = std::fs::read(t.path("warm.exe")).unwrap();
        let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        let field = pe + 4 + 20 + 68;
        assert_eq!(
            u16::from_le_bytes(image[field..field + 2].try_into().unwrap()),
            if subsystem == "console" { 3 } else { 2 }
        );
        check_pe_runtime(&t, "warm.exe", value);
    }
}

#[test]
fn mingw_input_constructor_insert_and_delete_keep_runtime_behavior() {
    if !tools() || !has("x86_64-w64-mingw32-gcc") {
        return;
    }
    let t = P::new();
    for (name, source) in [
        ("main", "extern volatile int value; int main(void) { return value; }"),
        ("state", "volatile int value=10;"),
        ("empty", "void marker(void) {}"),
        ("ctor", "extern volatile int value; __attribute__((constructor)) static void init(void) { value += 20; }"),
    ] {
        std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
        run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(t.dir.path()));
    }
    let directory = t.path("bald-bin");
    std::fs::create_dir(&directory).unwrap();
    std::os::unix::fs::symlink(bald_executable(), directory.join("ld.lld")).unwrap();
    // A driver configured `--with-ld=<path>` (Ubuntu's) runs that ld whatever
    // `-B` and `-fuse-ld` say; collect2 -v prints the linker it runs.
    let probe = Command::new("x86_64-w64-mingw32-gcc")
        .current_dir(t.dir.path())
        .arg(format!("-B{}/", directory.display()))
        .args(["-fuse-ld=lld", "-v", "main.o", "state.o", "empty.o", "-o", "probe.exe"])
        .output()
        .unwrap();
    if !String::from_utf8_lossy(&probe.stderr).contains(&format!("{}/ld.lld", directory.display())) {
        eprintln!("skipping: x86_64-w64-mingw32-gcc ignores -B/-fuse-ld=lld (built --with-ld)");
        return;
    }
    for (shape, expected) in [("empty", 10), ("ctor", 30), ("empty", 10)] {
        std::fs::copy(t.path(&format!("{shape}.o")), t.path("selected.o")).unwrap();
        for (prefix, image, cached) in
            [(reference_lld_dir(), "reference.exe", false), (directory.as_path(), "warm.exe", true)]
        {
            let mut command = Command::new("x86_64-w64-mingw32-gcc");
            command.current_dir(t.dir.path()).arg(format!("-B{}/", prefix.display())).args([
                "-fuse-ld=lld",
                "main.o",
                "state.o",
                "selected.o",
                "-o",
                image,
            ]);
            if cached {
                command.arg("-Wl,--no-fork,--threads=1,--stats,--incremental").env("BALD_CACHE", t.path("warm.cache"));
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{shape}: {}", stderr(&output));
            if cached {
                assert!(
                    !stderr(&output).contains("patch-link"),
                    "input-owned constructor geometry patched: {}",
                    stderr(&output)
                );
            }
            check_pe_runtime(&t, image, expected);
        }
    }
}
