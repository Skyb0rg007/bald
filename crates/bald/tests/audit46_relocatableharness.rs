//! Round-46 relocatable-output harness findings (scratchpad/harness/reloc-r): bald's `-r` (GNU personality
//! against GNU ld 2.44 `-r`, ld.lld personality against LLD 23 `-r`) over small compiler-generated C/C++
//! programs, compared by the partial object itself and by final links of it done by GNU ld, LLD and both
//! bald personalities (executables, shared libraries and `--gc-sections`).
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("audit46_relocatableharness").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding a symlink named `name` to bald.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Runs `program args` in `dir` with `BALD_CACHE=0`; panics with its stderr on failure.
fn ok(dir: &Path, program: &str, args: &[&str]) {
    let out = Command::new(program).args(args).current_dir(dir).env("BALD_CACHE", "0").output().unwrap();
    assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
}

/// Runs `./exe` in `dir`: (stdout, exit code or None for a signal).
fn run(dir: &Path, exe: &str) -> (String, Option<i32>) {
    let out = Command::new(dir.join(exe)).current_dir(dir).output().unwrap();
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

const IFUNC_LIB: &str = r#"static int impl1(void) { return 11; }
static int impl2(void) { return 22; }
int ifunc_sel = 0;
static void *resolve_fi(void) { return ifunc_sel ? (void *)impl2 : (void *)impl1; }
int fi(void) __attribute__((ifunc("resolve_fi")));
int (*pfa)(void) = fi;
"#;

const IFUNC_MAIN: &str = r#"#include <stdio.h>
extern int (*pfa)(void);
int main(void) { printf("fi=%d\n", pfa()); return 0; }
"#;

/// `ld.lld -r lib.o -o part.o`, then `part.o` linked by `ld.lld -shared` into `libp.so`, and a program
/// calling through the library's `pfa`.  Returns the program's output and exit code.
fn ifunc_library_from_partial(dir: &Path, partial_linker: &Path, final_linker: &Path) -> (String, Option<i32>) {
    let p = partial_linker.to_str().unwrap();
    let f = final_linker.to_str().unwrap();
    ok(dir, p, &["-r", "lib.o", "-o", "part.o"]);
    ok(dir, f, &["-shared", "-soname", "libp.so", "part.o", "-o", "libp.so"]);
    let ld_path = format!("--ld-path={f}");
    ok(dir, "clang", &["-fuse-ld=lld", &ld_path, "main.o", "libp.so", "-Wl,-rpath,$ORIGIN", "-o", "prog"]);
    run(dir, "prog")
}

/// Severity: runtime. Input: compiler-generated (`gcc -O2 -fPIC` of a library with a GNU `ifunc` whose
/// resolver reads a global, and a data pointer initialised with the ifunc's address).
///
/// Rule (LLD 23 `-r`): the non-local symbols of a relocatable output keep the symbol-table insertion
/// order of the inputs (here `ifunc_sel`, `fi`, `pfa`, as gcc emitted them). A later ld.lld link of the
/// partial object allocates GOT slots and dynamic relocations in that order, so in the shared library the
/// `R_X86_64_GLOB_DAT ifunc_sel` slot the resolver reads precedes the symbolic `R_X86_64_64 fi` (whose
/// processing by ld.so calls the resolver).
///
/// bald's ld.lld personality writes the non-local symbols in another order (here `fi`, `pfa`,
/// `ifunc_sel`, for gcc's and clang's objects alike). The shared library built from bald's partial
/// object (by LLD 23 or by bald) then has `R_X86_64_64 fi` before `GLOB_DAT ifunc_sel`: ld.so runs the
/// resolver while its GOT slot is still unrelocated and the program dies with SIGSEGV at load. The same
/// library built from LLD's partial object (or straight from lib.o) runs and prints `fi=11`. Found by the
/// round-46 `-r` harness (ifunc unit, gcc and clang `-fPIC`, `-r` alone, `--whole-archive`, `-r` of `-r`,
/// `-T module.lds`). Likely the relocatable symbol-table writer of the ld.lld personality.
#[test]
fn lld_partial_link_keeps_input_symbol_order_that_later_dynamic_relocations_follow() {
    if !have("gcc") || !have("clang") {
        eprintln!("skipping: gcc or clang missing");
        return;
    }
    let dir = scratch("ifunc_symbol_order");
    std::fs::write(dir.join("lib.c"), IFUNC_LIB).unwrap();
    std::fs::write(dir.join("main.c"), IFUNC_MAIN).unwrap();
    ok(&dir, "gcc", &["-O2", "-fPIC", "-c", "lib.c", "-o", "lib.o"]);
    ok(&dir, "gcc", &["-O2", "-c", "main.c", "-o", "main.o"]);
    let bald = bald_as(&dir, "ld.lld");
    let reference = reference_lld_path(Flavor::LdLld);
    if reference.exists() {
        let (out, code) = ifunc_library_from_partial(&dir, &reference, &reference);
        assert_eq!((out.as_str(), code), ("fi=11\n", Some(0)), "LLD 23 -r + LLD 23 -shared");
    }
    let (out, code) = ifunc_library_from_partial(&dir, &bald, &bald);
    assert_eq!(
        (out.as_str(), code),
        ("fi=11\n", Some(0)),
        "the library linked from bald's `ld.lld -r` output must run like the one from LLD's"
    );
}
