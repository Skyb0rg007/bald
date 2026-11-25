#![cfg(target_os = "linux")]
//! Round-28 audit findings for sanitizer and instrumentation builds and the
//! tools that read their output, compared with LLD 23 (ld.lld personality).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// The address of `name` in `.symtab`.
fn symbol_address(file: &Path, name: &str) -> String {
    let out = run_ok(Command::new("nm").arg(file), "nm");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text.lines().find(|line| line.split_whitespace().nth(2) == Some(name)).expect("symbol in nm output");
    format!("0x{}", line.split_whitespace().next().expect("address"))
}

/// The `.symtab` order of the global and weak symbols in `names`.
fn symtab_order(file: &Path, names: &[&str]) -> Vec<String> {
    let out = run_ok(Command::new("readelf").args(["-sW"]).arg(file), "readelf -s");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let symtab = text.split("Symbol table '.symtab'").nth(1).expect(".symtab present");
    symtab
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7))
        .filter(|name| names.contains(name))
        .map(str::to_owned)
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (clang -O1 C with the
/// glibc-style strong/weak alias pattern; found through clang
/// `-fsanitize=hwaddress -fsanitize-hwaddress-experimental-aliasing`
/// reports, whose allocation frames read `__sanitizer_malloc` with bald and
/// `malloc` with LLD 23, and through `clang -static` glibc programs, where
/// 143 of 2302 function addresses symbolize to a different alias).
/// LLD 23 writes the non-local `.symtab` entries in symbol-table insertion
/// order (files in command-line order, each file's symbols in its own
/// symtab order). bald's ld.lld personality writes them in an unrelated
/// (hash-like) order: for an object whose symtab lists `impl alias_m
/// alias_z alias_a`, LLD keeps that order and bald writes `alias_a impl
/// alias_m alias_z`. llvm-symbolizer (used by every sanitizer runtime to
/// symbolize report frames) names an address after the last of the
/// same-sized symbols there, so LLD's output symbolizes `impl`'s address as
/// `alias_a` and bald's as `alias_z`: sanitizer stack traces, perf/addr2line
/// style tools and crash reports name different functions.
#[test]
fn lld_symtab_globals_keep_insertion_order_for_alias_symbolization() {
    if !tools(&["clang", "nm", "readelf", "llvm-symbolizer"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    std::fs::write(
        dir.join("al.c"),
        "int impl(int x) { return x + 1; }\n\
         int alias_z(int) __attribute__((alias(\"impl\")));\n\
         int alias_a(int) __attribute__((alias(\"impl\")));\n\
         int alias_m(int) __attribute__((weak, alias(\"impl\")));\n\
         int main(int c, char **v) { return alias_a(c) + alias_z(c) + alias_m(c); }\n",
    )
    .expect("write al.c");
    run_ok(Command::new("clang").current_dir(dir).args(["-O1", "-c", "al.c", "-o", "al.o"]), "clang -c");
    let bald = bald_as(dir, "ld.lld");
    let names = ["impl", "alias_m", "alias_z", "alias_a"];
    let mut results = Vec::new();
    for (linker, output) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald, "bald")] {
        run_ok(
            Command::new("clang")
                .current_dir(dir)
                .env("BALD_CACHE", "0")
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args(["al.o", "-o", output]),
            output,
        );
        let file = dir.join(output);
        let address = symbol_address(&file, "impl");
        let out = run_ok(
            Command::new("llvm-symbolizer").arg(format!("--obj={}", file.display())).arg(&address),
            "llvm-symbolizer",
        );
        let name = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or_default().to_owned();
        results.push((symtab_order(&file, &names), name));
    }
    assert_eq!(results[0].0, names, "LLD 23 behaviour changed");
    assert_eq!(results[0].1, "alias_a", "LLD 23 behaviour changed");
    assert_eq!(results[1], results[0], "(.symtab alias order, llvm-symbolizer name): bald vs LLD 23");
}

#[test]
fn lld_emitted_relocations_follow_global_insertion_order() {
    if !tools(&["clang", "readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("refs.s"),
        ".text\n.globl _start,z,a\n_start: ret\nz: ret\na: ret\n.data\n.quad z\n.quad a\n",
    )
    .unwrap();
    run_ok(Command::new("clang").current_dir(dir.path()).args(["-c", "refs.s", "-o", "refs.o"]), "assemble");
    let mut results = Vec::new();
    for (linker, out) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald_as(dir.path(), "ld.lld"), "bald")] {
        run_ok(
            Command::new(linker).current_dir(dir.path()).env("BALD_CACHE", "0").args([
                "--emit-relocs",
                "refs.o",
                "-o",
                out,
            ]),
            "link",
        );
        let dump = run_ok(Command::new("readelf").current_dir(dir.path()).args(["-rW", out]), "read relocations");
        let names: Vec<_> = String::from_utf8_lossy(&dump.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.get(2) == Some(&"R_X86_64_64")).then(|| fields[4].to_owned())
            })
            .collect();
        results.push(names);
    }
    assert_eq!(results[0], ["z", "a"]);
    assert_eq!(results[1], results[0]);
}
