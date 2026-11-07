#![cfg(target_os = "linux")]
//! Round-23 audit of the GNU-personality LTO and library-demand repairs
//! of round 22 (command roots across script/DSO replay, settled DSO
//! references in plugin rescans, deferred default aliases and interposing IR
//! definitions, rescan archive placement), found by re-running and reducing
//! the round-22 fuzz seeds and by a differential demand/LTO fuzzer against
//! GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and, when installed, `ref/ld` (GNU ld
/// 2.44), for `gcc -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for sub in ["bald", "ref"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join("ld")).unwrap();
        if gnu_ld().is_file() {
            std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join("ld")).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.dir.join(file), text).unwrap();
    }

    /// Write `file` and compile it with `gcc <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(Command::new("gcc").args(flags).args(["-c", file]).current_dir(&self.dir), "gcc");
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        ok(Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir), "ar");
    }

    /// Link `args` with `gcc -B<linker>/ -o <out>`.
    fn link(&self, linker: &str, out: &str, args: &[&str]) {
        ok(
            Command::new("gcc")
                .arg(format!("-B{}/", self.dir.join(linker).display()))
                .args(["-o", out])
                .args(args)
                .env("BALD_CACHE", "0")
                .current_dir(&self.dir),
            &format!("{linker} link of {out}"),
        );
    }

    /// Run `program` (in the case directory, finding its libraries there).
    fn run(&self, program: &str) -> String {
        let out = Command::new(self.dir.join(program))
            .env("LD_LIBRARY_PATH", &self.dir)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    fn reference(&self) -> bool {
        gnu_ld().is_file()
    }
}

fn have_gcc_lto(dir: &Path) -> bool {
    std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
    let ok = Command::new("gcc")
        .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
        .current_dir(dir)
        .output()
        .is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

/// Severity: rejection. Input: compiler-generated (a `gcc -flto` program
/// calling a symbol-versioned shared library that itself needs a function
/// from a second `--as-needed` library, where an IR object listed after the
/// libraries also calls that function, as in `gcc -flto main.o -lfoo -lbar
/// extra.o` with Ubuntu's default `--as-needed`; round-22 demand fuzzer seed
/// 61242, reduced; also `-pie`, `-O2`, AArch64 (GNU ld 2.44 cross) and
/// clang's LLVMgold, and `-shared` outputs, where bald silently drops the
/// provider's `DT_NEEDED` instead).
///
/// GNU ld keeps an `--as-needed` library that defines a name another
/// loaded shared library leaves undefined, and an IR object read later that
/// references the same name binds to that library's definition. In
/// `gcc -flto m.o -L. -Wl,--as-needed -lS -lP n.o` (IR `m.o` calls
/// `g@@S_1` from `libS.so`, whose `g` calls `f`; `libP.so` defines `f`;
/// IR `n.o` calls `f`), GNU ld 2.44 writes `NEEDED libS.so, libP.so` and the
/// program prints `P`. bald's GNU personality refuses the link: "undefined
/// symbol: f (strong reference from claimed IR)" (clang: "./libS.so:
/// undefined reference to `f'"). With an unversioned `libS.so`, with a
/// native `m.o` or `n.o`, with `n.o` before the libraries, or with
/// `--no-as-needed` for `-lP` bald agrees. The plugin rescan neither keeps
/// `libP.so` for the deferred `libS.so` nor reopens it for `n.o`.
/// Likely: crates/bald-resolve-extract-demand/src/lib.rs (`demanded_by_shared`
/// with the fa430ca03 `settled_shared` backward-plugin check) /
/// crates/bald-resolve-extract-types/src/demand.rs.
#[test]
fn gnu_deferred_versioned_library_keeps_its_as_needed_provider_for_a_later_ir_object() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("s.map", "S_1 { global: *; };\n");
    case.compile(&["-fPIC"], "s.c", "const char *f(void);\nconst char *g(void) { return f(); }\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "s.o", "-Wl,--version-script=s.map", "-Wl,-soname,libS.so", "-o", "libS.so"])
            .current_dir(&case.dir),
        "libS.so",
    );
    case.compile(&["-fPIC"], "p.c", "const char *f(void) { return \"P\"; }\n");
    ok(
        Command::new("gcc").args(["-shared", "p.o", "-Wl,-soname,libP.so", "-o", "libP.so"]).current_dir(&case.dir),
        "libP.so",
    );
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *g(void);\nint main(void) { puts(g()); return 0; }\n",
    );
    case.compile(&["-flto"], "n.c", "const char *f(void);\nconst char *h(void) { return f(); }\n");
    let args = ["-flto", "m.o", "-L.", "-Wl,--as-needed", "-lS", "-lP", "n.o", "-Wl,--no-as-needed"];
    let needed = |out: &str| {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&case.dir), "readelf -d");
        let text = String::from_utf8_lossy(&dynamic.stdout).into_owned();
        ["libS.so", "libP.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(
            (case.run("ref.out"), needed("ref.out")),
            ("P\n".to_owned(), vec!["libS.so", "libP.so"]),
            "GNU ld 2.44"
        );
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), needed("bald.out")),
        ("P\n".to_owned(), vec!["libS.so", "libP.so"]),
        "libP.so defines f for libS.so and for the later IR object"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linked against two static libraries of native C objects with
/// constructors in the "wrong" order, where only GNU ld's post-plugin
/// rescan finds the member of the first library that a member of the
/// second one needs; found probing the 86a9d425c "Preserve GNU rescan
/// archive placement" repair with an archive that loaded nothing in the
/// first pass; also `-pie`, a later regular object and clang's LLVMgold).
///
/// GNU ld places a member that the post-plugin rescan extracts from an
/// archive which contributed nothing in the first pass after the archive
/// members already loaded behind the preceding input file (before the next
/// regular object, `find_rescan_insertion`), so it follows the members it
/// was extracted for. With IR `o1.o` calling `m_a01`, `libL2.a` = `a21.o`
/// (constructor `ctor a21`) and `libL0.a` = `a01.o` (constructor `ctor
/// a01`, calls `m_a21`), `gcc -flto o1.o libL2.a libL0.a`: GNU ld 2.44
/// prints `ctor a01`, `ctor a21`. bald's GNU personality inserts `a21.o`
/// at the archive's command-line position, before `a01.o`, and prints
/// `ctor a21`, `ctor a01`, so static constructors run in a different order.
/// When `libL2.a` also loads a member in the first pass (the round-22 seed
/// 80008 case) both linkers agree.
/// Likely: crates/bald-elf-archive-prepare/src/retained.rs (the 86a9d425c
/// rescan placement anchors members of archives with no first-pass loads at
/// the archive's own position).
#[test]
fn gnu_rescan_member_of_an_archive_without_first_pass_loads_follows_earlier_members() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-O1"],
        "a21.c",
        "#include <stdio.h>\nvoid m_a21(void) {}\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a21\"); }\n",
    );
    case.compile(
        &["-O1"],
        "a01.c",
        "#include <stdio.h>\nvoid m_a21(void);\nvoid m_a01(void) { m_a21(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a01\"); }\n",
    );
    case.ar("libL2.a", &["a21.o"]);
    case.ar("libL0.a", &["a01.o"]);
    case.compile(&["-flto"], "o1.c", "void m_a01(void);\nint main(void) { m_a01(); return 0; }\n");
    let args = ["-flto", "o1.o", "libL2.a", "libL0.a"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor a01\nctor a21\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor a01\nctor a21\n", "the rescanned a21.o follows a01.o");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling a function that an `--as-needed` symbol-versioned shared library
/// and a later `--no-as-needed` versioned library both define, where the
/// later library needs another function of the first one; round-22 demand
/// fuzzer seed 61099 (the first library in a `GROUP ( AS_NEEDED ( ... ) )`
/// linker script), reduced; also clang's LLVMgold and an unversioned second
/// library, where only the version binding (`f@L2_1` instead of plain `f`)
/// differs).
///
/// GNU ld does not count an IR object's plain reference to a default-version
/// definition (`f@@L2_1`) as `--as-needed` demand, so `libL2.so` contributes
/// no definitions when it is read; the later library then defines `f`, and
/// when `libL2.so` becomes needed for that library's reference to `h`, it
/// only supplies names that are still undefined. In
/// `gcc -flto mf.o -L. -Wl,--as-needed -lL2 -Wl,--no-as-needed -lL0`
/// (`libL2.so` defines `f@@L2_1` and `h@@L2_1`; `libL0.so` defines
/// `f@@L0_1` and calls `h`), GNU ld 2.44 writes `NEEDED libL2.so,
/// libL0.so`, imports `f@L0_1` and the program prints `L0`. bald's GNU
/// personality imports `f@L2_1` and the program prints `L2`. The round-22
/// repair (seed 60014) handles the first library staying unneeded, or being
/// needed by generated code; here a shared library's reference makes it
/// needed. Without `-flto` both linkers bind `f@L2_1`.
/// Likely: crates/bald-lto-symbols/src/initial_bindings.rs (`preserve_at`)
/// / crates/bald-resolve-symver/src/dynamic_defaults.rs (a library kept for
/// a DSO reference re-binds the IR object's default-version name).
#[test]
fn gnu_ir_default_version_reference_stays_with_the_later_library_when_a_dso_needs_the_first() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("L2.map", "L2_1 { global: *; };\n");
    case.write("L0.map", "L0_1 { global: *; };\n");
    case.compile(&["-fPIC"], "l2.c", "const char *f(void) { return \"L2\"; }\nconst char *h(void) { return \"h\"; }\n");
    case.compile(
        &["-fPIC"],
        "l0.c",
        "const char *f(void) { return \"L0\"; }\nconst char *h(void);\nconst char *k(void) { return h(); }\n",
    );
    for (name, object) in [("L2", "l2.o"), ("L0", "l0.o")] {
        ok(
            Command::new("gcc")
                .arg("-shared")
                .arg(object)
                .arg(format!("-Wl,--version-script={name}.map"))
                .arg(format!("-Wl,-soname,lib{name}.so"))
                .arg(format!("-olib{name}.so"))
                .current_dir(&case.dir),
            name,
        );
    }
    case.compile(
        &["-flto"],
        "mf.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args = ["-flto", "mf.o", "-L.", "-Wl,--as-needed", "-lL2", "-Wl,--no-as-needed", "-lL0"];
    let imports = |out: &str| {
        let symbols = ok(Command::new("readelf").args(["--dyn-syms", "-W", out]).current_dir(&case.dir), "readelf");
        String::from_utf8_lossy(&symbols.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().nth(7))
            .filter(|name| name.starts_with("f@"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(
            (case.run("ref.out"), imports("ref.out")),
            ("L0\n".to_owned(), vec!["f@L0_1".to_owned()]),
            "GNU ld 2.44"
        );
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), imports("bald.out")),
        ("L0\n".to_owned(), vec!["f@L0_1".to_owned()]),
        "libL0.so settled f before libL2.so became needed"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// with an optional (weak) reference to a function that an `--as-needed`
/// symbol-versioned library and a later `--no-as-needed` versioned library
/// both define, while a strong call makes the first library needed;
/// round-22 demand fuzzer seed 60043, reduced; also `-O2` and clang's
/// LLVMgold).
///
/// GNU ld does not count an IR object's plain reference to a default-version
/// definition as `--as-needed` demand (the round-22 seed-60014 rule), weak
/// or not: `libW2.so` contributes no definitions when it is read, `libW0.so`
/// defines `f`, and the post-LTO rescan reopens `libW2.so` only for `g`. In
/// `gcc -flto mw.o -L. -Wl,--as-needed -lW2 -Wl,--no-as-needed -lW0`
/// (`mw.o` weakly references `f` and calls `g`; `libW2.so` defines
/// `f@@L2_1` and `g@@L2_1`; `libW0.so` defines `f@@L0_1`), GNU ld 2.44
/// imports `f@L0_1` and the program prints `L0 g`. bald's GNU personality
/// imports `f@L2_1` and prints `L2 g`. With a strong reference to `f`
/// (round-22 `gnu_ir_default_version_reference_binds_the_later_needed_library`)
/// or without `-flto` both linkers agree.
/// Likely: crates/bald-link-lto/src/lib.rs (`strong_references` feeds
/// `initial_bindings::preserve_at` only strong IR references, so a weak
/// one keeps the earlier library's default alias).
#[test]
fn gnu_weak_ir_default_version_reference_binds_the_later_needed_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("W2.map", "L2_1 { global: *; };\n");
    case.write("W0.map", "L0_1 { global: *; };\n");
    case.compile(&["-fPIC"], "w2.c", "const char *f(void) { return \"L2\"; }\nconst char *g(void) { return \"g\"; }\n");
    case.compile(&["-fPIC"], "w0.c", "const char *f(void) { return \"L0\"; }\n");
    for (name, object) in [("W2", "w2.o"), ("W0", "w0.o")] {
        ok(
            Command::new("gcc")
                .arg("-shared")
                .arg(object)
                .arg(format!("-Wl,--version-script={name}.map"))
                .arg(format!("-Wl,-soname,lib{name}.so"))
                .arg(format!("-olib{name}.so"))
                .current_dir(&case.dir),
            name,
        );
    }
    case.compile(
        &["-flto"],
        "mw.c",
        "#include <stdio.h>\n__attribute__((weak)) const char *f(void);\nconst char *g(void);\n\
         int main(void) { printf(\"%s %s\\n\", f ? f() : \"none\", g()); return 0; }\n",
    );
    let args = ["-flto", "mw.o", "-L.", "-Wl,--as-needed", "-lW2", "-Wl,--no-as-needed", "-lW0"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "L0 g\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "L0 g\n", "the weak IR reference to f@@L2_1 is not demand: libW0.so binds f");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// forcing a function with `-Wl,-u,<name>` (or `--require-defined`, or an
/// implicit script `EXTERN` before the object), as plugin-registration
/// builds do, where a symbol-versioned `--as-needed` library and a later
/// unversioned library both define it; round-22 demand fuzzer seed 61182
/// (RISC-V), reduced; also x86-64 and clang's LLVMgold).
///
/// Neither a `-u` name alone (no object references it) nor an IR object's
/// plain reference to a default-version definition alone (the round-22
/// seed-60014 rule) makes GNU ld keep an `--as-needed` library, but the
/// two together do: GNU ld's undefined entry for the root carries the IR
/// object's strong reference, so the first library defining the name is
/// needed and binds it. In
/// `gcc -flto -Wl,-u,f m.o -L. -Wl,--as-needed -lL0 -lL1` (IR `m.o` calls
/// `f`; `libL0.so` defines `f@@L0_1`; `libL1.so` defines `f` beside a
/// constructor), GNU ld 2.44 writes only `NEEDED libL0.so`, imports
/// `f@L0_1` and the program prints `L0`. bald's GNU personality drops
/// `libL0.so`, keeps `libL1.so`, and the program prints `ctor L1`, `L1`.
/// Without `-u`, without `-flto`, with an unversioned `libL0.so` or with a
/// versioned `libL1.so` bald agrees; `--export-dynamic-symbol` (not a
/// regular reference in GNU ld) correctly gives `L1` in both.
/// Likely: crates/bald-resolve-extract-worklist/src/held.rs
/// (`command_ir_roots`, 232a2da98: a command root beside IR demand is
/// marked local when its only earlier provider is an `--as-needed` library
/// retained by IR, but here the root itself is the regular demand that
/// retains it).
#[test]
fn gnu_undefined_root_beside_ir_reference_needs_the_first_versioned_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("L0.map", "L0_1 { global: *; };\n");
    case.compile(&["-fPIC"], "l0.c", "const char *f(void) { return \"L0\"; }\n");
    case.compile(
        &["-fPIC"],
        "l1.c",
        "#include <stdio.h>\nconst char *f(void) { return \"L1\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor L1\"); }\n",
    );
    ok(
        Command::new("gcc")
            .args(["-shared", "l0.o", "-Wl,--version-script=L0.map", "-Wl,-soname,libL0.so", "-o", "libL0.so"])
            .current_dir(&case.dir),
        "libL0.so",
    );
    ok(
        Command::new("gcc").args(["-shared", "l1.o", "-Wl,-soname,libL1.so", "-o", "libL1.so"]).current_dir(&case.dir),
        "libL1.so",
    );
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL0", "-lL1", "-Wl,--no-as-needed"];
    let needed = |out: &str| {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&case.dir), "readelf -d");
        let text = String::from_utf8_lossy(&dynamic.stdout).into_owned();
        ["libL0.so", "libL1.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), needed("ref.out")), ("L0\n".to_owned(), vec!["libL0.so"]), "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), needed("bald.out")),
        ("L0\n".to_owned(), vec!["libL0.so"]),
        "the -u root is regular demand for libL0.so's f@@L0_1"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling a function that a symbol-versioned `--as-needed` library and a
/// static library both define, where another shared library linked later
/// also calls it; round-22 demand fuzzer seed 61040 (AArch64, the first
/// library named through an `INPUT` linker script), reduced; also x86-64,
/// `-z now`, a bitcode archive member and clang's LLVMgold).
///
/// GNU ld does not count an IR object's plain reference to a default-version
/// definition (`f@@V_1`) as `--as-needed` demand, so `libV.so` is not
/// needed when it is read; the archive member then defines `f` for the
/// program, and the later library's reference to `f` is already satisfied
/// by that regular definition, so nothing reopens `libV.so`. In
/// `gcc -flto m.o -L. -Wl,--as-needed -lV -lD -lA` (IR `m.o` calls `f` and
/// `d`; `libV.so` defines `f@@V_1` beside a constructor; `libD.so` defines
/// `d` calling `f`; `libA.a(a.o)` defines `f`), GNU ld 2.44 writes only
/// `NEEDED libD.so`, exports the program's `f` and prints `A A`. bald's GNU
/// personality also keeps `libV.so` (first in `DT_NEEDED`), so its
/// constructor runs (`ctor V`). Without `libD.so`'s reference, without
/// `-flto`, or with an unversioned `libV.so` both linkers agree.
/// Likely: crates/bald-resolve-extract-types/src/demand.rs (`settled_shared`,
/// fa430ca03: a backward plugin-rescan DSO reference counts as settled only
/// by a kept shared library, not by a regular definition) /
/// crates/bald-resolve-extract-demand/src/lib.rs (`demanded_by_shared`).
#[test]
fn gnu_dso_reference_settled_by_an_archive_member_does_not_retain_an_earlier_versioned_library() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("V.map", "V_1 { global: *; };\n");
    case.compile(
        &["-fPIC"],
        "v.c",
        "#include <stdio.h>\nconst char *f(void) { return \"V\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor V\"); }\n",
    );
    ok(
        Command::new("gcc")
            .args(["-shared", "v.o", "-Wl,--version-script=V.map", "-Wl,-soname,libV.so", "-o", "libV.so"])
            .current_dir(&case.dir),
        "libV.so",
    );
    case.compile(&["-fPIC"], "d.c", "const char *f(void);\nconst char *d(void) { return f(); }\n");
    ok(
        Command::new("gcc").args(["-shared", "d.o", "-Wl,-soname,libD.so", "-o", "libD.so"]).current_dir(&case.dir),
        "libD.so",
    );
    case.compile(&["-fPIC"], "a.c", "const char *f(void) { return \"A\"; }\n");
    case.ar("libA.a", &["a.o"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nconst char *d(void);\n\
         int main(void) { printf(\"%s %s\\n\", f(), d()); return 0; }\n",
    );
    let args = ["-flto", "m.o", "-L.", "-Wl,--as-needed", "-lV", "-lD", "-lA", "-Wl,--no-as-needed"];
    let needed = |out: &str| {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&case.dir), "readelf -d");
        let text = String::from_utf8_lossy(&dynamic.stdout).into_owned();
        ["libV.so", "libD.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), needed("ref.out")), ("A A\n".to_owned(), vec!["libD.so"]), "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), needed("bald.out")),
        ("A A\n".to_owned(), vec!["libD.so"]),
        "libA.a(a.o) settles libD.so's reference to f"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose objects and libraries are interleaved, `gcc -flto main.o libA.a
/// extra.o -lfoo`, where the static library and a later shared library
/// both define a function only `extra.o` calls; round-22 demand fuzzer seed
/// 61271 (an archive member left unexported), reduced; also a native
/// `extra.o`, `--no-as-needed`, `--as-needed` and clang's LLVMgold).
///
/// GNU ld scans every archive after the first claimed IR file again once
/// the plugin has added its objects (the rescan bald models as
/// `rescan_after_plugin`), and on that rescan a name that only a shared
/// library after the archive defines still extracts the archive's member:
/// with IR `mf.o` (calls `h` and `g`), `libAF.a(af.o)` (defines `q` beside
/// a constructor), IR `nf.o` (defines `h` calling `q`) and `libLF.so`
/// (defines `q` and `g`), `gcc -flto mf.o -L. -lAF nf.o -lLF`: GNU ld 2.44
/// extracts `af.o`, exports the program's `q` and prints `ctor af`, `A 1`.
/// bald's GNU personality leaves `af.o` out and binds `q` to `libLF.so`
/// (`L 1`). With `-lLF` before `-lAF`, with every object before the
/// archive, or without `-flto` (no rescan) both linkers print `L 1`.
/// Likely: crates/bald-resolve-scan-order / crates/bald-input-rank
/// (`rescan_after_plugin` treats a later shared library's definition as
/// settling the name before the archive's post-plugin rescan).
#[test]
fn gnu_post_plugin_rescan_extracts_an_archive_member_for_a_later_shared_definition() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "lf.c", "const char *q(void) { return \"L\"; }\nint g(void) { return 1; }\n");
    ok(
        Command::new("gcc").args(["-shared", "lf.o", "-Wl,-soname,libLF.so", "-o", "libLF.so"]).current_dir(&case.dir),
        "libLF.so",
    );
    case.compile(
        &["-fPIC"],
        "af.c",
        "#include <stdio.h>\nconst char *q(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor af\"); }\n",
    );
    case.ar("libAF.a", &["af.o"]);
    case.compile(&["-flto"], "nf.c", "const char *q(void);\nconst char *h(void) { return q(); }\n");
    case.compile(
        &["-flto"],
        "mf.c",
        "#include <stdio.h>\nint g(void);\nconst char *h(void);\n\
         int main(void) { printf(\"%s %d\\n\", h(), g()); return 0; }\n",
    );
    let args = ["-flto", "mf.o", "-L.", "-lAF", "nf.o", "-lLF"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor af\nA 1\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor af\nA 1\n", "the post-plugin rescan of libAF.a extracts af.o for q");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// with an optional (weak) hook that the link also forces with
/// `-Wl,-u,<hook>` (or a script `EXTERN`), where only an `--as-needed`
/// shared library (Ubuntu's gcc default) defines the hook; found probing the
/// 232a2da98 command-root repair with weak IR references; also a
/// symbol-versioned library and clang's LLVMgold).
///
/// The root and the weak IR reference do not make GNU ld keep the
/// `--as-needed` library, and GCC's (or LLVM's) LTO output then references
/// the hook strongly, so GNU ld 2.44 refuses
/// `gcc -flto -Wl,-u,f mf.o -L. -Wl,--as-needed -lF` ("undefined reference
/// to `f'"; `libF.so` defines `f`, `mf.o` declares it weak and calls it if
/// present). bald's GNU personality links, drops `libF.so` from
/// `DT_NEEDED`, and leaves a strong `GLOBAL UND f` in `.dynsym`: the
/// program does not start ("symbol lookup error: undefined symbol: f").
/// Without any library bald reports the undefined reference like GNU ld;
/// with `--no-as-needed` both link and print `L0`.
/// Likely: crates/bald-elf-lto-diagnostics (the post-LTO undefined check
/// accepts a definition from an `--as-needed` library the link then drops)
/// / crates/bald-resolve-extract-worklist/src/held.rs (`command_ir_roots`).
#[test]
fn gnu_forced_weak_ir_hook_is_not_left_unresolved_after_dropping_its_as_needed_library() {
    if !have(&["gcc"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "lf.c", "const char *f(void) { return \"L0\"; }\n");
    ok(
        Command::new("gcc").args(["-shared", "lf.o", "-Wl,-soname,libF.so", "-o", "libF.so"]).current_dir(&case.dir),
        "libF.so",
    );
    case.compile(
        &["-flto"],
        "mf.c",
        "#include <stdio.h>\nextern __attribute__((weak)) const char *f(void);\n\
         int main(void) { puts(f ? f() : \"none\"); return 0; }\n",
    );
    let link = |linker: &str, out: &str| {
        Command::new("gcc")
            .arg(format!("-B{}/", case.dir.join(linker).display()))
            .args(["-o", out, "-flto", "-Wl,-u,f", "mf.o", "-L.", "-Wl,--as-needed", "-lF", "-Wl,--no-as-needed"])
            .env("BALD_CACHE", "0")
            .current_dir(&case.dir)
            .output()
            .unwrap()
    };
    if case.reference() {
        let out = link("ref", "ref.out");
        assert!(!out.status.success(), "GNU ld 2.44 reports the undefined reference");
    }
    let out = link("bald", "bald.out");
    if out.status.success() {
        let run = case.run("bald.out");
        assert!(
            !run.contains("symbol lookup error"),
            "bald linked a program whose strong reference to f has no provider:\n{run}"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (a C program that defines,
/// or links a shared library defining, a function an implicit linker script
/// lists in `EXTERN` (the script form of `-u`, given before the objects),
/// linked with a static library whose member holds a weak fallback for it
/// beside a constructor; demand fuzzer seeds 230135 (`gcc -flto`) and
/// 230107 (native, `-shared`, the archive inside a `GROUP` script),
/// reduced; also `-flto`, `-no-pie` and a versioned library).
///
/// GNU ld adds `EXTERN` names to the undefined list when the script is
/// read, exactly like `-u`; an input read before the archive that defines
/// the name settles it, so the archive's member stays out. With `ext.ld` =
/// `EXTERN(f1)`: `gcc ext.ld m.o -L. -lA` (`m.o` defines `f1`) prints
/// `main`, and `gcc ext.ld u.o -L. -lL -lA` (`u.o` calls `f1`, `libL.so`
/// defines it) prints `L` (GNU ld 2.44). bald's GNU personality extracts
/// `libA.a(a0.o)` for the root in both: the first prints `ctor a0`,
/// `main`; the second binds `f1` to the member's weak fallback and prints
/// `ctor a0`, `a0`. With `-Wl,-u,f1` instead of the script, or with the
/// script after the objects, both linkers agree.
/// Likely: crates/bald-resolve-extract/src/engine.rs (`script_seeds` are
/// queued after `drop_defined_command_line_seeds`, so an `EXTERN` seed is
/// never dropped when a later input defines the name before the archive)
/// / crates/bald-resolve-extract-worklist/src/held.rs (`settled_script_roots`).
#[test]
fn gnu_script_extern_root_defined_before_the_archive_extracts_no_member() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        &["-fPIC"],
        "a0.c",
        "#include <stdio.h>\n__attribute__((weak)) const char *f1(void) { return \"a0\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a0\"); }\n",
    );
    case.ar("libA.a", &["a0.o"]);
    case.write("ext.ld", "EXTERN(f1)\n");
    case.compile(
        &[],
        "m.c",
        "#include <stdio.h>\nconst char *f1(void) { return \"main\"; }\nint main(void) { puts(f1()); return 0; }\n",
    );
    case.compile(&["-fPIC"], "l.c", "const char *f1(void) { return \"L\"; }\n");
    ok(
        Command::new("gcc").args(["-shared", "l.o", "-Wl,-soname,libL.so", "-o", "libL.so"]).current_dir(&case.dir),
        "libL.so",
    );
    case.compile(&[], "u.c", "#include <stdio.h>\nconst char *f1(void);\nint main(void) { puts(f1()); return 0; }\n");
    let defined = ["ext.ld", "m.o", "-L.", "-lA"];
    let shared = ["ext.ld", "u.o", "-L.", "-lL", "-lA"];
    if case.reference() {
        case.link("ref", "ref1.out", &defined);
        case.link("ref", "ref2.out", &shared);
        assert_eq!(
            (case.run("ref1.out"), case.run("ref2.out")),
            ("main\n".to_owned(), "L\n".to_owned()),
            "GNU ld 2.44"
        );
    }
    case.link("bald", "bald1.out", &defined);
    case.link("bald", "bald2.out", &shared);
    assert_eq!(
        (case.run("bald1.out"), case.run("bald2.out")),
        ("main\n".to_owned(), "L\n".to_owned()),
        "f1 is defined before libA.a is scanned"
    );
}
