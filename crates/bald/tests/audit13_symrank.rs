//! Round-13 audit: LLD-compatible symbol-table insertion ranks (ld.lld
//! personality), which number `.iplt`/PLT slots and order `.dynsym`.
#![cfg(target_os = "linux")]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run(command: &mut Command) -> Output {
    let out = command.output().unwrap_or_else(|err| panic!("spawn {command:?}: {err}"));
    assert!(
        out.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A directory whose `ld.lld` is bald, for `gcc -B<dir>/ -fuse-ld=lld`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).unwrap();
    }
    bin
}

fn compile(dir: &Path, sources: &[(&str, &str)], extra: &[&str]) {
    for (name, text) in sources {
        std::fs::write(dir.join(format!("{name}.c")), text).unwrap();
        run(Command::new("gcc")
            .current_dir(dir)
            .args(["-O2", "-c"])
            .args(extra)
            .arg(format!("{name}.c"))
            .arg("-o")
            .arg(format!("{name}.o")));
    }
}

/// Link with gcc driving the reference LLD (`bald == false`) or bald's
/// ld.lld personality, run the program, and return (stdout, exit code).
fn link_and_run(dir: &Path, bald: bool, mode: &str, inputs: &[&str]) -> (String, Option<i32>) {
    let exe = dir.join(format!("{}{mode}", if bald { "bald" } else { "lld" }));
    let mut command = Command::new("gcc");
    command.current_dir(dir).env("BALD_CACHE", "0");
    if bald {
        command.arg(format!("-B{}/", bald_dir(dir).display())).arg("-fuse-ld=lld");
    } else {
        command.args(bald_test_support_lld::fuse_ld_lld());
    }
    run(command.arg(mode).args(inputs).arg(format!("-Wl,-rpath,{}", dir.display())).arg("-o").arg(&exe));
    let out = Command::new(&exe).output().expect("run program");
    (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
}

/// Severity: runtime. Input: compiler-generated (gcc `-O2` objects with
/// GNU `ifunc` attributes, archived by `ar rcs` in plain file order; seen
/// first as `.dynsym` order differences by the round-13 differential
/// fuzzer of archives/`--start-lib` groups, seeds 100 and 28).
///
/// LLD 23's `ObjFile::initializeSymbols` inserts *every* global of a file
/// being parsed into the symbol table first, and only then resolves its
/// undefined symbols, so an archive member extracted by one of those
/// undefined references (a lazy symbol already in the table) is parsed
/// after all of the current file's names are inserted. bald's rank replay
/// (`IdReplay::drain` and `epochs::Replay::expand` in
/// `crates/bald-symbol-insertion`) loads the member at the undefined
/// reference itself, ranking the nested member's names before the rest of
/// the current file's symbols. gcc and clang list an ifunc symbol after the
/// undefined symbols its file references, so `libm.a = [m2.o m1.o m3.o]`
/// with `main → x (m1) → y (m2) → h (m3)` gives LLD the rank order
/// `x y g … h` but bald `x y h … g`; `.iplt` slots follow that order, so
/// bald applies `h`'s IRELATIVE first and `h`'s resolver calls `g` through
/// an unfilled `.igot` slot: `-no-pie` prints `12` (LLD `11`) and `-pie`
/// crashes with SIGSEGV. Same result with `--threads=1`.
#[test]
fn lld_member_extracted_by_undefined_ranks_after_the_whole_parent_file() {
    if !cfg!(target_arch = "x86_64") || !have("gcc") || !have("ar") {
        eprintln!("skipping: needs an x86-64 host with gcc and ar");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    compile(
        dir,
        &[
            (
                "m1",
                "int y(void);\nint x(void) { return y() + 10; }\n\
                 static int g_impl(void) { return 1; }\n\
                 static void *g_resolver(void) { return (void *)g_impl; }\n\
                 int g(void) __attribute__((ifunc(\"g_resolver\")));\n",
            ),
            ("m2", "int h(void);\nint y(void) { return h(); }\n"),
            (
                "m3",
                "int g(void);\nstatic int h_one(void) { return 1; }\n\
                 static int h_two(void) { return 2; }\n\
                 static void *h_resolver(void) { return g() == 1 ? (void *)h_one : (void *)h_two; }\n\
                 int h(void) __attribute__((ifunc(\"h_resolver\")));\n",
            ),
            ("main", "#include <stdio.h>\nint x(void);\nint main(void) { printf(\"%d\\n\", x()); return 0; }\n"),
        ],
        &[],
    );
    run(Command::new("ar").current_dir(dir).args(["rcs", "libm.a", "m2.o", "m1.o", "m3.o"]));
    for mode in ["-no-pie", "-pie"] {
        let expected = link_and_run(dir, false, mode, &["main.o", "libm.a"]);
        assert_eq!(expected, ("11\n".to_string(), Some(0)), "reference LLD {mode}");
        let actual = link_and_run(dir, true, mode, &["main.o", "libm.a"]);
        assert_eq!(actual, expected, "bald ld.lld {mode}: IRELATIVE order differs from LLD's insertion order");
    }
}

/// Severity: runtime. Input: compiler-generated (gcc `-O2` objects with
/// GNU `ifunc` attributes and a `gcc -shared -fPIC` plugin library that
/// calls back into the program; seen first as `.dynsym` order differences
/// by the round-13 differential fuzzer, seed 3).
///
/// LLD 23's `SharedFile::parse` inserts a shared library's dynamic symbols
/// in `.dynsym` order when the library is read, its *undefined* ones too
/// (`addSymbol(Undefined{...})`), so a name the library references gets its
/// insertion rank at the library's command-line position. bald's
/// `bald_symbol_insertion_names::names` gives a DSO only its definitions
/// (`dso.defs`), so the library's undefined `g` is ranked only where a
/// later object first mentions it. With `main.o -lplug a.o c.o b.o`, where
/// `libplug.so` calls `g`, `a.o` defines ifunc `h` whose resolver calls
/// `helper` (`c.o`), which calls ifunc `g` (`b.o`), LLD ranks `g` before
/// `h` and fills `g`'s `.iplt` slot first (`1 1`); bald applies `h`'s
/// IRELATIVE first, its resolver reaches `g` through an unfilled slot:
/// `-no-pie` prints `2 1`, `-pie` crashes with SIGSEGV.
#[test]
fn lld_shared_library_undefined_references_rank_at_the_library() {
    if !cfg!(target_arch = "x86_64") || !have("gcc") {
        eprintln!("skipping: needs an x86-64 host with gcc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    compile(
        dir,
        &[
            (
                "main",
                "#include <stdio.h>\nint plug(void);\nint api(void);\n\
                 int main(void) { printf(\"%d %d\\n\", api(), plug()); return 0; }\n",
            ),
            (
                "a",
                "int helper(void);\nstatic int h_one(void) { return 1; }\n\
                 static int h_two(void) { return 2; }\n\
                 static void *h_resolver(void) { return helper() == 1 ? (void *)h_one : (void *)h_two; }\n\
                 int h(void) __attribute__((ifunc(\"h_resolver\")));\nint api(void) { return h(); }\n",
            ),
            ("c", "int g(void);\nint helper(void) { return g(); }\n"),
            (
                "b",
                "static int g_impl(void) { return 1; }\n\
                 static void *g_resolver(void) { return (void *)g_impl; }\n\
                 int g(void) __attribute__((ifunc(\"g_resolver\")));\n",
            ),
        ],
        &[],
    );
    compile(dir, &[("plug", "int g(void);\nint plug(void) { return g(); }\n")], &["-fPIC"]);
    let mut shared = Command::new("gcc");
    shared.current_dir(dir).args(bald_test_support_lld::fuse_ld_lld());
    run(shared.args(["-shared", "plug.o", "-o", "libplug.so"]));
    let inputs = ["main.o", "-L.", "-lplug", "a.o", "c.o", "b.o"];
    for mode in ["-no-pie", "-pie"] {
        let expected = link_and_run(dir, false, mode, &inputs);
        assert_eq!(expected, ("1 1\n".to_string(), Some(0)), "reference LLD {mode}");
        let actual = link_and_run(dir, true, mode, &inputs);
        assert_eq!(actual, expected, "bald ld.lld {mode}: IRELATIVE order differs from LLD's insertion order");
    }
}
