#![cfg(target_os = "linux")]
//! Round-22 audit of the GNU-personality LTO and library-demand repairs
//! (default-version identity, deferred IR demand, settled IR command-line
//! roots, post-plugin rescans), found by probing around the repairs and by a
//! differential demand/LTO fuzzer (GCC slim/fat, clang LLVMgold,
//! x86-64/AArch64/RISC-V) against GNU ld 2.44.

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

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose implicit linker script forces a registration function out of a
/// static library with `EXTERN(name)`, the script form of `-u`, while a
/// later fallback library defines the same name beside a constructor;
/// found probing the a0a476ea2 "settled IR command-line roots" repair with
/// each root spelling; also AArch64 and `-ffat-lto-objects`).
///
/// GNU ld adds a script's `EXTERN` names to the same undefined-symbol list
/// as `-u`, so the LTO plugin is told a regular reference keeps the name
/// (`LDPR_PREVAILING_DEF`, not `..._IRONLY`): the bitcode definition stays
/// global and the name stays defined through the post-plugin rescan. With
/// `ext.ld` holding `EXTERN(f1)`, `libir.a(irs.o)` (bitcode, `f1`) and
/// `libnat.a(nat.o)` (`f1` plus a constructor printing `ctor nat`),
/// `gcc -O2 -flto ext.ld main.o libir.a libnat.a`: GNU ld 2.44 keeps the
/// bitcode `f1` as a global symbol and leaves `nat.o` out (no output).
/// bald's GNU personality lets LTO internalize (or with `-O2` delete) the
/// bitcode `f1`, then the rescan finds `f1` undefined and extracts
/// `nat.o`, whose constructor runs. With `-Wl,-u,f1` (or `--undefined`,
/// `--require-defined`, `--export-dynamic-symbol`) instead of `EXTERN`,
/// with clang's LLVMgold, or without `-flto` both linkers agree.
/// Likely: crates/bald-link-lto/src/lib.rs (`native.references` takes
/// `symbol_options.undefined` and `-T` script references but not the
/// positional EXTERN names of implicit scripts).
#[test]
fn gnu_implicit_script_extern_keeps_a_bitcode_definition_prevailing() {
    if !have(&["gcc", "ar", "nm"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&[], "main.c", "int main(void) { return 0; }\n");
    case.compile(&["-O2", "-flto"], "irs.c", "const char *f1(void) { return \"ir\"; }\n");
    case.compile(
        &[],
        "nat.c",
        "#include <stdio.h>\nconst char *f1(void) { return \"nat\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor nat\"); }\n",
    );
    case.ar("libir.a", &["irs.o"]);
    case.ar("libnat.a", &["nat.o"]);
    case.write("ext.ld", "EXTERN(f1)\n");
    let args = ["-O2", "-flto", "ext.ld", "main.o", "libir.a", "libnat.a"];
    let global_f1 = |out: &str| {
        let nm = ok(Command::new("nm").arg(out).current_dir(&case.dir), "nm");
        String::from_utf8_lossy(&nm.stdout).lines().filter(|line| line.ends_with(" f1")).map(str::to_owned).count()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "", "GNU ld 2.44 leaves libnat.a(nat.o) out");
        assert_eq!(global_f1("ref.out"), 1, "GNU ld 2.44 keeps the bitcode f1");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "", "EXTERN(f1) keeps the bitcode f1 prevailing: nat.o must stay out");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling a function that an `--as-needed` shared library and a later
/// static library both define, with `-Wl,-u,<name>` forcing the archive
/// member into the link; Ubuntu's gcc passes `--as-needed` by default;
/// found probing the a0a476ea2 "settled IR command-line roots" repair with
/// shared-library providers; also AArch64 (GNU ld 2.44 cross) and
/// `-ffat-lto-objects`).
///
/// With a command-line root for a name that an IR object also references
/// and that only an `--as-needed` library (unversioned) defines before the
/// archive, GNU ld 2.44 still extracts the archive member for the root and
/// the program uses the member's definition (the library stays `NEEDED`).
/// In `gcc -flto -Wl,-u,f g.o -L. -Wl,--as-needed -lLu -lA` (IR `g.o`
/// calls `f`, `libLu.so` defines `f`, `libA.a(ar.o)` defines `f` beside a
/// constructor), GNU ld prints `ctor ar` and `A` and exports `f` from the
/// program. bald's GNU personality treats the root as satisfied by
/// `libLu.so`, leaves `ar.o` out and the program prints `L`. Without
/// `-u`, without `-flto`, with `--no-as-needed`, or with clang's LLVMgold
/// (where GNU ld also extracts `ar.o` but drops `libLu.so`) both linkers
/// agree.
/// Likely: crates/bald-resolve-extract-seeds/src/original.rs /
/// crates/bald-resolve-extract-shadows (the settled original-IR history
/// that a0a476ea2 lets close a command-line root counts a definition from
/// an `--as-needed` library kept for IR demand).
#[test]
fn gnu_undefined_root_beside_ir_demand_extracts_the_member_after_an_as_needed_library() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\n");
    ok(
        Command::new("gcc").args(["-shared", "l.o", "-o", "libLu.so", "-Wl,-soname,libLu.so"]).current_dir(&case.dir),
        "libLu.so",
    );
    case.compile(
        &[],
        "ar.c",
        "#include <stdio.h>\nconst char *f(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor ar\"); }\n",
    );
    case.ar("libA.a", &["ar.o"]);
    case.compile(
        &["-O1", "-flto"],
        "g.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args =
        ["-flto", "-Wl,-u,f", "g.o", "-L.", "-Wl,--as-needed", "-lLu", "-lA", "-Wl,--no-as-needed", "-Wl,-rpath,."];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor ar\nA\n", "GNU ld 2.44 extracts libA.a(ar.o) for -u f");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor ar\nA\n", "the -u root must extract ar.o after the as-needed libLu.so");
}

/// Builds `lib<name>.so` defining `f` (returning `name`) at the default
/// version `<name>_1`.
fn versioned_library(case: &Case, name: &str) {
    case.compile(&["-fPIC"], &format!("{name}.c"), &format!("const char *f(void) {{ return \"{name}\"; }}\n"));
    case.write(&format!("{name}.map"), &format!("{name}_1 {{ global: *; }};\n"));
    ok(
        Command::new("gcc")
            .args(["-shared", &format!("{name}.o"), &format!("-Wl,--version-script={name}.map")])
            .args([format!("-Wl,-soname,lib{name}.so"), "-o".to_owned(), format!("lib{name}.so")])
            .current_dir(&case.dir),
        "versioned library",
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling a function that an `--as-needed` shared library and a later
/// `--no-as-needed` shared library both define at their default versions,
/// as glibc-style versioned libraries do; round-22 demand fuzzer seed 60014
/// (AArch64, the first library named through an `INPUT` linker script),
/// reduced; also x86-64, `-ffat-lto-objects`, `-pie` and `-shared`).
///
/// GNU ld does not count an IR object's plain reference to a default-version
/// definition (`f@@L1_1`) as `--as-needed` demand (the rule e9e7ab75c
/// restored for later archives), so the later library's definition binds
/// first and the post-LTO rescan finds `f` defined. In
/// `gcc -flto mm.o -L. -Wl,--as-needed -lL1 -Wl,--no-as-needed -lL0`
/// (`libL1.so` defines `f@@L1_1`, `libL0.so` defines `f@@L0_1`), GNU ld
/// 2.44 writes only `NEEDED libL0.so`, imports `f@L0_1` and the program
/// prints `L0`. bald's GNU personality keeps `libL1.so`, imports `f@L1_1`
/// and the program prints `L1`. With an unversioned `libL0.so`, without
/// `-flto`, with clang's LLVMgold, or with both libraries `--as-needed`
/// both linkers agree.
/// Likely: crates/bald-lto-symbols/src/initial_bindings.rs (`preserve_at`
/// keeps the as-needed library's default alias for the generated reference
/// whenever the IR referrer precedes it, without checking that a later
/// regular provider already settled the name) / crates/bald-resolve-symver
/// /src/dynamic_defaults.rs.
#[test]
fn gnu_ir_default_version_reference_binds_the_later_needed_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    versioned_library(&case, "L1");
    versioned_library(&case, "L0");
    case.compile(
        &["-O1", "-flto"],
        "mm.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args = ["-flto", "mm.o", "-L.", "-Wl,--as-needed", "-lL1", "-Wl,--no-as-needed", "-lL0", "-Wl,-rpath,."];
    let needed = |out: &str| {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&case.dir), "readelf -d");
        let text = String::from_utf8_lossy(&dynamic.stdout).into_owned();
        ["libL1.so", "libL0.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), needed("ref.out")), ("L0\n".to_owned(), vec!["libL0.so"]), "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), needed("bald.out")),
        ("L0\n".to_owned(), vec!["libL0.so"]),
        "the IR reference to f@@L1_1 is not as-needed demand: libL0.so binds f"
    );
    // When generated code needs the first library for another name, it is
    // loaded by the post-LTO rescan, after libL0.so has settled `f`.
    case.compile(
        &["-fPIC"],
        "l1g.c",
        "const char *f(void) { return \"L1\"; }\nconst char *g(void) { return \"g\"; }\n",
    );
    ok(
        Command::new("gcc")
            .args(["-shared", "l1g.o", "-Wl,--version-script=L1.map", "-Wl,-soname,libL1.so", "-o", "libL1.so"])
            .current_dir(&case.dir),
        "libL1.so with g",
    );
    case.compile(
        &["-O1", "-flto"],
        "mm.c",
        "#include <stdio.h>\nconst char *f(void);\nconst char *g(void);\n\
         int main(void) { printf(\"%s %s\\n\", f(), g()); return 0; }\n",
    );
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "L0 g\n", "GNU ld 2.44 binds f to libL0.so");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "L0 g\n", "libL1.so is loaded after libL0.so settled f");
}

/// Severity: rejection. Input: compiler-generated (a C program with an
/// implicit linker script `PROVIDE(f0 = alt_a00);` naming a default that a
/// static library supplies, `gcc main.o alias.ld libL.a o0.o`, where a later
/// object also defines `f0`; round-22 LTO fuzzer seed 80002 (clang ThinLTO
/// `-shared`), reduced to native objects; executables and `-shared` alike).
///
/// GNU ld activates a positional PROVIDE whose symbol is still undefined
/// when the script is opened (`m.o` calls `f0`), reads its expression and
/// extracts `libL.a(a.o)` for `alt_a00` ("to satisfy reference by file
/// (alt_a00)" in the map), and the PROVIDE's definition stands: GNU ld 2.44
/// links and the program prints `alt` (the same as with `a.o` named
/// directly, or with no `o0.o`). bald refuses the link: "the assignment to
/// `f0`: linker script: undefined symbol `alt_a00` in a script
/// expression". Its archive scan treats the PROVIDE as inactive because
/// `o0.o` defines `f0` later and extracts nothing for `alt_a00`, while its
/// final evaluation treats the PROVIDE as having defined `f0` first. Without
/// `o0.o`, with `a.o` instead of `libL.a`, or with `o0.o` before the script
/// bald agrees with GNU ld.
/// Likely: crates/bald-elf-provide-facts / crates/bald-resolve-extract-
/// expressions (the expression read of a positional PROVIDE is dropped
/// when a later input defines the PROVIDE's symbol).
#[test]
fn gnu_positional_provide_reads_its_archive_default_despite_a_later_definition() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        &[],
        "main.c",
        "#include <stdio.h>\nconst char *f0(void);\nint main(void) { puts(f0()); return 0; }\n",
    );
    case.compile(&[], "a.c", "const char *alt_a00(void) { return \"alt\"; }\n");
    case.compile(&[], "o0.c", "const char *f0(void) { return \"o0\"; }\n");
    case.ar("libL.a", &["a.o"]);
    case.write("alias.ld", "PROVIDE(f0 = alt_a00);\n");
    let args = ["main.o", "alias.ld", "libL.a", "o0.o"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "alt\n", "GNU ld 2.44 extracts libL.a(a.o) for the PROVIDE");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "alt\n");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linked against two static libraries of native C objects with
/// constructors, where a member of the second library needs a member of the
/// first one; GNU ld's post-plugin archive rescan resolves it; round-22 LTO
/// fuzzer seed 80008 (AArch64), reduced; also x86-64, clang LTO through
/// LLVMgold and an IR member in the first library).
///
/// GNU ld inserts a member that the post-plugin rescan extracts from an
/// archive beside the members it loaded from that archive earlier, so its
/// sections, `.init_array` entries included, precede those of a later
/// archive's members. With IR `o0.o` calling `m_a01` and `m_a20`,
/// `libL2.a` = `a20.o`, `a21.o` (constructor `ctor a21`) and `libL0.a` =
/// `a01.o` (constructor `ctor a01`, calls `m_a21`), `gcc -flto o0.o libL2.a
/// libL0.a` (`a21.o` is only found by the rescan): GNU ld 2.44 prints
/// `ctor a21`, `ctor a01`. bald's GNU personality appends `a21.o` after
/// `a01.o` and prints `ctor a01`, `ctor a21`, so static constructors run in
/// a different order (initialization-order dependencies between libraries
/// break). The 89a719a31 repair "Preserve GNU LTO native chronology" keeps
/// first-pass extraction order but not this rescan insertion point.
/// Likely: crates/bald-elf-archive-prepare/src/retained.rs (`order`: "new
/// archive loads follow all pre-plugin reads").
#[test]
fn gnu_post_plugin_rescan_member_joins_its_archives_earlier_members() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-flto"],
        "o0.c",
        "void m_a01(void);\nvoid m_a20(void);\nint main(void) { m_a01(); m_a20(); return 0; }\n",
    );
    case.compile(&[], "a20.c", "void m_a20(void) {}\n");
    case.compile(
        &[],
        "a21.c",
        "#include <stdio.h>\nvoid m_a21(void) {}\n__attribute__((constructor)) static void c(void) { puts(\"ctor a21\"); }\n",
    );
    case.compile(
        &[],
        "a01.c",
        "#include <stdio.h>\nvoid m_a21(void);\nvoid m_a01(void) { m_a21(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a01\"); }\n",
    );
    case.ar("libL2.a", &["a20.o", "a21.o"]);
    case.ar("libL0.a", &["a01.o"]);
    let args = ["-flto", "o0.o", "libL2.a", "libL0.a"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor a21\nctor a01\n", "GNU ld 2.44 places a21.o with libL2.a");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor a21\nctor a01\n", "the rescanned a21.o joins libL2.a's members");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linked `--as-needed` (Ubuntu's gcc default) against three shared
/// libraries, the middle one calling a function that both of the others
/// define; round-22 demand fuzzer seed 60053 (AArch64), reduced; also
/// x86-64, versioned libraries and `-shared`).
///
/// GNU ld keeps an `--as-needed` library for a non-weak reference of
/// another needed shared library only when the reference is undefined as
/// the library is read, and the post-plugin rescan reopens earlier
/// libraries only for names that are still undefined. In
/// `gcc -flto mo.o -L. -Wl,--as-needed -lL1 -lLS -lL0` (IR `mo.o` calls
/// `h`; `libLS.so` defines `h` calling `f`; `libL1.so` and `libL0.so` each
/// define `f`), `f` is undefined only from `libLS.so` on, so `libL0.so`
/// supplies it and GNU ld 2.44 writes `NEEDED libLS.so, libL0.so`; the
/// program prints `L0`. bald's GNU personality also keeps `libL1.so` (first
/// in DT_NEEDED), so the loader binds `f` there and the program prints
/// `L1`. Without `-flto` both linkers agree (`L0`), as they do without
/// `libL0.so` (both reopen `libL1.so`).
/// Likely: crates/bald-resolve-scan-order/src/lib.rs (97af40792 lets the
/// post-plugin rescan frontier satisfy shared-library references from an
/// earlier `--as-needed` library even when a later one already defined the
/// name in the first pass).
#[test]
fn gnu_post_plugin_rescan_does_not_reopen_an_earlier_library_for_a_settled_dso_reference() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    for (name, source) in [
        ("L1", "const char *f(void) { return \"L1\"; }\n"),
        ("L0", "const char *f(void) { return \"L0\"; }\n"),
        ("LS", "const char *f(void);\nconst char *h(void) { return f(); }\n"),
    ] {
        case.compile(&["-fPIC"], &format!("{name}.c"), source);
        ok(
            Command::new("gcc")
                .args(["-shared", &format!("{name}.o"), "-Wl,--allow-shlib-undefined"])
                .args([format!("-Wl,-soname,lib{name}.so"), "-o".to_owned(), format!("lib{name}.so")])
                .current_dir(&case.dir),
            "shared library",
        );
    }
    case.compile(
        &["-O1", "-flto"],
        "mo.c",
        "#include <stdio.h>\nconst char *h(void);\nint main(void) { puts(h()); return 0; }\n",
    );
    let args =
        ["-flto", "mo.o", "-L.", "-Wl,--as-needed", "-lL1", "-lLS", "-lL0", "-Wl,--no-as-needed", "-Wl,-rpath,."];
    let needed = |out: &str| {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&case.dir), "readelf -d");
        let text = String::from_utf8_lossy(&dynamic.stdout).into_owned();
        ["libL1.so", "libLS.so", "libL0.so"].into_iter().filter(|lib| text.contains(lib)).collect::<Vec<_>>()
    };
    let want = ("L0\n".to_owned(), vec!["libLS.so", "libL0.so"]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), needed("ref.out")), want, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!((case.run("bald.out"), needed("bald.out")), want, "libL1.so is not needed: f was settled by libL0.so");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` (or clang
/// LLVMgold) program that replaces a function of a symbol-versioned shared
/// library which the library itself calls through its PLT, linked
/// `--as-needed` (Ubuntu's gcc default); round-22 demand fuzzer seed 60080,
/// reduced; also AArch64, `-ffat-lto-objects`, `-pie` and a bitcode
/// archive member supplying the replacement).
///
/// GNU ld exports a program's definition of a name that a shared library it
/// links against also defines, so the program's copy interposes on the
/// library's own calls. With `libL1.so` defining `f4@@L1_1` and
/// `g@@L1_1` (`g` returns `f4()`), and IR `m5.o` defining `f4` and printing
/// `g()`, `gcc -flto m5.o -L. -Wl,--as-needed -lL1`: GNU ld 2.44 puts `f4`
/// in `.dynsym` and the program prints `A`. bald's GNU personality writes
/// no `f4` and the program prints `L`: the library keeps calling its own
/// copy. With an unversioned library, with `--no-as-needed`, or without
/// `-flto` bald agrees. The library is needed only once the post-LTO code
/// references `g` (a plain IR reference to a default version is not
/// first-pass demand, e9e7ab75c); bald does not record the deferred
/// library's definition of `f4` as a dynamic definition of the program's
/// symbol when it is finally loaded.
/// Likely: crates/bald-lto-symbols/src/initial_bindings.rs (`preserve_at`)
/// / crates/bald-resolve-symver/src/dynamic_defaults.rs (the deferred
/// `--as-needed` library's default-version definitions do not mark the
/// regular definition `def_dynamic` for export).
#[test]
fn gnu_lto_definition_shadowing_a_deferred_versioned_library_is_exported() {
    if !have(&["gcc", "nm"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-O1", "-fPIC"],
        "l.c",
        "const char *f4(void) { return \"L\"; }\nconst char *g(void) { return f4(); }\n",
    );
    case.write("l.map", "L1_1 { global: *; };\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "l.o", "-Wl,--version-script=l.map", "-Wl,-soname,libL1.so", "-o", "libL1.so"])
            .current_dir(&case.dir),
        "libL1.so",
    );
    case.compile(
        &["-O1", "-flto"],
        "m5.c",
        "#include <stdio.h>\nconst char *g(void);\nconst char *f4(void) { return \"A\"; }\n\
         int main(void) { puts(g()); return 0; }\n",
    );
    let args = ["-flto", "m5.o", "-L.", "-Wl,--as-needed", "-lL1", "-Wl,--no-as-needed", "-Wl,-rpath,."];
    let exported = |out: &str| {
        let nm = ok(Command::new("nm").args(["-D", "--defined-only", out]).current_dir(&case.dir), "nm -D");
        String::from_utf8_lossy(&nm.stdout).lines().any(|line| line.ends_with(" f4"))
    };
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), exported("ref.out")), ("A\n".to_owned(), true), "GNU ld 2.44 exports f4");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), exported("bald.out")),
        ("A\n".to_owned(), true),
        "f4 must be exported so it interposes on libL1.so's call"
    );
}

/// Severity: rejection. Input: compiler-generated (C++ template static data
/// (`template <int N> int T1_t<N>::v`, a COMDAT group) instantiated in a
/// `g++ -flto` archive member, in a native member of the same archive that
/// only GNU ld's post-plugin rescan extracts, and in a shared library;
/// round-22 LTO fuzzer seed 80067, reduced (there `-O0` gives a wrong value,
/// 196 instead of 198, instead of the rejection); also `-ffat-lto-objects`).
///
/// GNU ld keeps the first loader's copy of a COMDAT group: the plugin
/// registers the bitcode member's groups when it is claimed, so the same
/// group in a member extracted later (here by the post-plugin rescan) is
/// discarded. In `g++ -flto main2.o libL2.a -L. -lS2 libL1.a`
/// (`libL2.a` = native `a21.o` (group `T1_t<1>::v` = 196, `m_a21`) and IR
/// `a23.o` (the group = 198, weak `f1`); `libS2.so` instantiates the group
/// too; `libL1.a(a10.o)` calls `m_a21`), `main2.o` loads `a23.o` and the
/// rescan loads `a21.o` for `a10.o`. GCC writes the prevailing `v` into its
/// LTO output as a plain global, and GNU ld 2.44 links and prints `a23 198`.
/// bald's GNU personality keeps `a21.o`'s group and refuses the link:
/// "duplicate symbol: T1_t<1>::v" (ltrans object vs `libL2.a(a21.o)`).
/// Clang's LLVMgold keeps the group in its output and both linkers agree.
/// Likely: crates/bald-lto-comdat/src/lib.rs (ab32d3d46 "actual COMDAT load
/// order" seeds the IR group owners for first-pass loads only, not for
/// members of the post-plugin rescan).
#[test]
fn gnu_rescan_member_comdat_group_yields_to_the_bitcode_owner() {
    if !have(&["g++", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    let group = |value: u32| {
        format!("template <int N> struct T1_t {{ static int v; }};\ntemplate <int N> int T1_t<N>::v = {value};\n")
    };
    let gxx = |flags: &[&str], file: &str, text: String| {
        case.write(file, &text);
        ok(Command::new("g++").args(flags).args(["-fPIC", "-c", file]).current_dir(&case.dir), "g++");
    };
    gxx(&[], "a21.cc", group(196) + "extern \"C\" long m_a21(void) { return T1_t<1>::v; }\n");
    gxx(
        &["-flto"],
        "a23.cc",
        group(198)
            + "extern \"C\" __attribute__((weak)) const char *f1(void) { return \"a23\"; }\n\
               extern \"C\" long m_a23(void) { return T1_t<1>::v; }\n",
    );
    gxx(&[], "s2.cc", group(200) + "extern \"C\" long m_s2(void) { return T1_t<1>::v; }\n");
    ok(Command::new("g++").args(["-shared", "s2.o", "-o", "libS2.so"]).current_dir(&case.dir), "libS2.so");
    gxx(
        &[],
        "a10.cc",
        "extern \"C\" long m_a21(void);\nextern \"C\" long m_a10(void) { return m_a21(); }\n".to_owned(),
    );
    gxx(
        &[],
        "main2.cc",
        "#include <cstdio>\nextern \"C\" const char *f1(void);\nextern \"C\" long m_a10(void);\n\
         int main() { std::printf(\"%s %ld\\n\", f1(), m_a10()); return 0; }\n"
            .to_owned(),
    );
    ok(Command::new("gcc-ar").args(["rcs", "libL2.a", "a21.o", "a23.o"]).current_dir(&case.dir), "gcc-ar");
    case.ar("libL1.a", &["a10.o"]);
    let link = |linker: &str, out: &str| {
        ok(
            Command::new("g++")
                .arg(format!("-B{}/", case.dir.join(linker).display()))
                .args(["-flto", "-o", out, "main2.o", "libL2.a", "-L.", "-Wl,--no-as-needed", "-lS2", "libL1.a"])
                .args(["-Wl,-rpath,."])
                .env("BALD_CACHE", "0")
                .current_dir(&case.dir),
            &format!("{linker} link"),
        );
    };
    if case.reference() {
        link("ref", "ref.out");
        assert_eq!(case.run("ref.out"), "a23 198\n", "GNU ld 2.44 discards a21.o's copy of the group");
    }
    link("bald", "bald.out");
    assert_eq!(case.run("bald.out"), "a23 198\n");
}

/// Severity: rejection. Input: compiler-generated (a `gcc -flto` program
/// pinning a library function to an old, non-default version with
/// `__asm__(".symver f1,f1@L1_0")`, as compatibility shims for older
/// library releases do, linked with `-Wl,-u,f1` (or `--undefined=f1`, or a
/// script `EXTERN(f1)`); round-22 demand fuzzer seed 61085, reduced).
///
/// GNU ld leaves an unresolved command-line root undefined without an
/// error, and the IR object's reference is the pinned `f1@L1_0`, which
/// `libL1.so` (defining only `f1@L1_0`, no default `f1`) satisfies. With
/// `gcc -flto -Wl,-u,f1 m.o -L. -lL1`, GNU ld 2.44 links, imports
/// `f1@L1_0` and the program prints `old` (as both linkers do without
/// `-u`, and with a native `m.o`). bald's GNU personality refuses the link:
/// "undefined symbol: f1 (strong reference from claimed IR)", charging the
/// root's plain `f1` to the bitcode file, whose symbol table names the
/// pinned reference `f1`.
/// Likely: crates/bald-link-lto (the post-LTO check of strong IR
/// references) / crates/bald-lto-resolution (IR names of `.symver`-renamed
/// references are matched against the unversioned root).
#[test]
fn gnu_undefined_root_beside_a_pinned_ir_reference_is_not_an_ir_error() {
    if !have(&["gcc"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l.c",
        "const char *f1_old(void) { return \"old\"; }\n__asm__(\".symver f1_old,f1@L1_0\");\n\
         const char *other(void) { return \"o\"; }\n",
    );
    case.write("l.map", "L1_0 { };\nL1_1 { global: *; } L1_0;\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "l.o", "-Wl,--version-script=l.map", "-Wl,-soname,libL1.so", "-o", "libL1.so"])
            .current_dir(&case.dir),
        "libL1.so",
    );
    case.compile(
        &["-O1", "-flto"],
        "m.c",
        "#include <stdio.h>\nextern const char *f1(void);\n__asm__(\".symver f1,f1@L1_0\");\n\
         int main(void) { puts(f1()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f1", "m.o", "-L.", "-lL1", "-Wl,-rpath,."];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "old\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "old\n");
}
