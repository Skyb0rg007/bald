#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-33 audit: the ld.lld personality mixing native and bitcode
//! definitions (COMDAT, weak, alias, template static data, TLS) across
//! objects, archives and DSOs, compared with the pinned LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `ld.lld`.
fn bald_lld(dir: &Path) -> PathBuf {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit33-lldmix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compile `source` (C or C++ by `file`'s extension) to `<stem>.o` with
/// `-O1 -fPIC` plus `flags`.
fn compile(dir: &Path, file: &str, source: &str, flags: &[&str]) {
    std::fs::write(dir.join(file), source).unwrap();
    let (stem, ext) = file.rsplit_once('.').unwrap();
    let driver = if ext == "c" { "clang" } else { "clang++" };
    run_ok(
        Command::new(driver)
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIC"])
            .args(flags)
            .arg(file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        file,
    );
}

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// Link with clang++ through `linker` (`-fuse-ld=lld --ld-path=`), with
/// `$ORIGIN` as the run path.
fn link(dir: &Path, linker: &Path, args: &[&str], out: &str) {
    run_ok(
        Command::new("clang++")
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", linker.display()))
            .args(args)
            .arg("-Wl,-rpath,$ORIGIN")
            .arg("-o")
            .arg(out),
        out,
    );
}

fn run(dir: &Path, exe: &str) -> String {
    let out = run_ok(&mut Command::new(dir.join(exe)), exe);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (a program linked with
/// `--exclude-libs=ALL` and an export version script, against a DSO and a
/// `-flto` static archive that both carry a header-only template's static
/// data member; found by the round-33 native+bitcode mixing fuzzer, seed 384,
/// reduced to C).
///
/// LLD 23 marks every definition from an excluded archive member local
/// (`excludeLibs`) whether the member is native or bitcode, so an executable
/// does not export `shared_v` even though `libd.so` also defines it and the
/// version script says `global: *`: the DSO keeps its own copy and the
/// program prints "7 3" (native or bitcode member alike, and bald agrees for
/// the native member and for the bitcode member without the version script).
/// With a bitcode member and the version script, bald exports the
/// executable's `shared_v`, the DSO's references bind to it and the program
/// prints "7 7" (the C++ form: the DSO's template static data member and its
/// guard are preempted, so the DSO's own dynamic initializer is skipped).
#[test]
fn lld_exclude_libs_keeps_a_bitcode_member_definition_local_under_an_executable_version_script() {
    if !tools(&["clang", "clang++", "llvm-ar"]) {
        return;
    }
    let dir = scratch("exclude");
    compile(&dir, "d.c", "__attribute__((weak)) int shared_v = 3;\nint dso_get(void) { return shared_v; }\n", &[]);
    compile(
        &dir,
        "l.c",
        "__attribute__((weak)) int shared_v = 7;\nint lib_get(void) { return shared_v; }\n",
        &["-flto"],
    );
    compile(
        &dir,
        "m.c",
        "#include <stdio.h>\nint lib_get(void);\nint dso_get(void);\n\
         int main(void) { printf(\"%d %d\\n\", lib_get(), dso_get()); return 0; }\n",
        &[],
    );
    archive(&dir, "libl.a", &["l.o"]);
    std::fs::write(dir.join("v.map"), "{ global: *; };\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    link(&dir, &reference, &["-shared", "d.o"], "libd.so");
    let args = ["m.o", "libd.so", "libl.a", "-Wl,--exclude-libs=ALL", "-Wl,--version-script=v.map"];
    link(&dir, &reference, &args, "ref");
    link(&dir, &bald_lld(&dir), &args, "bald");
    let expected = run(&dir, "ref");
    assert_eq!(expected, "7 3\n", "LLD 23 keeps the excluded member's shared_v local");
    assert_eq!(run(&dir, "bald"), expected, "bald exports the excluded bitcode member's shared_v");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (clang -O1 C: a shared
/// library with a weak default-version definition `.symver foo_impl,
/// foo@@V2` in one file and a weak plain `foo` in a `-flto` file, both
/// overridable defaults, exported through a version script; found by the
/// round-33 symbol-version probes of native+bitcode mixing, reduced).
///
/// LLD 23 inserts `foo@@V2` under its stem `foo` (`SymbolTable::insert`), so
/// the two weak definitions are one symbol resolved in command-line order
/// whether the files are native or bitcode: with `e.o` (bitcode) first the
/// library's `foo@@V2` is "foo E", with `c.o` first it is "foo C". bald
/// agrees when both files are native or both are ThinLTO, but with one
/// native and one bitcode file it keeps the native definition in either
/// order (and between a full-LTO and a ThinLTO file, the full-LTO one), so
/// programs calling `foo` get the other body: "foo C" for `e.o c.o`.
#[test]
fn lld_default_version_definition_and_its_plain_name_resolve_in_input_order_across_bitcode() {
    if !tools(&["clang", "clang++"]) {
        return;
    }
    let dir = scratch("symver");
    compile(
        &dir,
        "c.c",
        "__attribute__((weak)) const char* foo_impl(void) { return \"foo C\"; }\n\
         __asm__(\".symver foo_impl, foo@@V2\");\n",
        &[],
    );
    compile(&dir, "e.c", "__attribute__((weak)) const char* foo(void) { return \"foo E\"; }\n", &["-flto"]);
    compile(&dir, "e-thin.c", "__attribute__((weak)) const char* foo(void) { return \"foo E\"; }\n", &["-flto=thin"]);
    compile(
        &dir,
        "drv.c",
        "#include <stdio.h>\nconst char* foo(void);\nint main(void) { puts(foo()); return 0; }\n",
        &[],
    );
    std::fs::write(dir.join("v.map"), "V2 { global: foo; local: *; };\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for ir in ["e.o", "e-thin.o"] {
        for (inputs, expected) in [([ir, "c.o"], "foo E\n"), (["c.o", ir], "foo C\n")] {
            let mut outputs = Vec::new();
            for linker in [&reference, &bald] {
                link(
                    &dir,
                    linker,
                    &[&["-shared", "-Wl,--version-script=v.map", "-Wl,-soname,libv.so"][..], &inputs].concat(),
                    "libv.so",
                );
                link(&dir, &reference, &["drv.o", "libv.so"], "drv");
                outputs.push(run(&dir, "drv"));
            }
            assert_eq!(outputs[0], expected, "LLD 23 {inputs:?}: the first weak definition wins");
            assert_eq!(
                outputs[1], outputs[0],
                "bald {inputs:?}: default-version and plain names compete in input order"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
