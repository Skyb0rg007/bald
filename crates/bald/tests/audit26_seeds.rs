#![cfg(target_os = "linux")]
//! Round-26 audit of the divergent fuzz seeds left over from round 25 (the
//! round-25 archive-chronology GNU LTO fuzzer and the round-22 demand and
//! ELF repair fuzzers), reduced and checked against GNU ld 2.44.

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

    /// Write `file` and compile it with `gcc -O1 <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(Command::new("gcc").arg("-O1").args(flags).args(["-c", file]).current_dir(&self.dir), "gcc");
    }

    /// `gcc -shared <object> -o <library>` with the system linker.
    fn shared(&self, object: &str, library: &str) {
        ok(
            Command::new("gcc")
                .args(["-shared", object, &format!("-Wl,-soname,{library}"), "-o", library])
                .current_dir(&self.dir),
            "gcc -shared",
        );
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

    /// The `libL*.so` entries of `out`'s `DT_NEEDED`, in order.
    fn needed(&self, out: &str) -> Vec<String> {
        let dynamic = ok(Command::new("readelf").args(["-dW", out]).current_dir(&self.dir), "readelf -d");
        String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1)?.split(']').next().map(str::to_owned))
            .filter(|name| name.starts_with("libL"))
            .collect()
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
/// whose function is forced with `-Wl,-u,<name>` (or a script `EXTERN`)
/// and defined both by an unversioned `--as-needed` shared library (Ubuntu's
/// gcc default) and by a later IR object or IR archive member; round-25
/// archive-chronology fuzzer seed 250423 (`-pie`), reduced; also `-no-pie`,
/// clang's LLVMgold and AArch64 (GNU ld 2.44 cross)).
///
/// With a command-line root beside an IR reference, GNU ld does not make
/// the `--as-needed` library that defines the root needed when a later IR
/// file defines it: in `gcc -flto -Wl,-u,f m.o -L. -lL n.o` (IR `m.o` calls
/// `f`; `libL.so` defines `f` beside a constructor; IR `n.o` defines `f`)
/// GNU ld 2.44 writes no `NEEDED libL.so`, does not export `f` and the
/// program prints `N`. bald's GNU personality keeps `libL.so` needed, its
/// constructor runs (`ctor L`, `N`) and `f` is exported from the program.
/// Without `-u`, without `-flto`, with `--no-as-needed`, with a native
/// `n.o`, or with a symbol-versioned `libL.so` (the case
/// `rooted_ir_libraries` handles) both linkers agree.
/// Likely: crates/bald-resolve-extract-worklist/src/held.rs
/// (`rooted_ir_libraries` only defers versioned `--as-needed` providers;
/// GNU defers an unversioned one too when the later definition is IR).
#[test]
fn gnu_undefined_root_beside_ir_reference_drops_an_unversioned_library_for_a_later_ir_definition() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l.c",
        "#include <stdio.h>\nconst char *f(void) { return \"L\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor L\"); }\n",
    );
    case.shared("l.o", "libL.so");
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    case.compile(&["-flto"], "n.c", "const char *f(void) { return \"N\"; }\n");
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL", "n.o", "-Wl,--no-as-needed"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), ("N\n".to_owned(), Vec::new()), "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        ("N\n".to_owned(), Vec::new()),
        "the later IR n.o settles the -u root: libL.so is not needed"
    );
    // A native definition contributes regular flags at its original read;
    // the same root must still retain the library in this case.
    case.compile(&[], "n.c", "const char *f(void) { return \"N\"; }\n");
    case.link("bald", "native.out", &args);
    assert_eq!(case.run("native.out"), "ctor L\nN\n");
    assert_eq!(case.needed("native.out"), ["libL.so"]);
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// forcing a library function with `-Wl,-u,<name>` (or
/// `--require-defined`, or a script `EXTERN`), with a static library before
/// that `--as-needed` shared library and an IR object after it whose
/// optimized-away code reads a variable both libraries define; round-22
/// demand fuzzer seed 61271 (`-pie`, `--require-defined`), reduced; also a
/// symbol-versioned library and clang's LLVMgold).
///
/// When a command-line root that an IR object references is defined by an
/// `--as-needed` library, GNU ld's first pass does not let that library
/// settle the later IR object's references, so the post-plugin rescan of
/// the earlier archive extracts the member defining them. In
/// `gcc -flto -Wl,-u,f m.o -L. -lA -lL n.o` (IR `m.o` calls `f`;
/// `libA.a(a.o)` defines `int v` beside a constructor; `libL.so` defines
/// `f` and `v`; IR `n.o` has a constructor and an unused function reading
/// `v`), GNU ld 2.44 extracts `a.o`, the program prints `ctor N`, `ctor A`,
/// `L` and exports `v`. bald's GNU personality leaves `a.o` out (`ctor N`,
/// `L`) and the library's `v` is not interposed. Without `-u` both leave
/// `a.o` out; with `--no-as-needed` both leave it out; with a live read of
/// `v` in `n.o` both extract it.
/// Likely: crates/bald-resolve-extract-worklist/src/held.rs /
/// crates/bald-input-rank (`rescan_after_plugin`: a library deferred for a
/// rooted IR reference still settles later IR references before the
/// archive's post-plugin rescan).
#[test]
fn gnu_undefined_root_beside_ir_reference_leaves_a_later_ir_reference_to_the_archive_rescan() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\nint v = 1;\n");
    case.shared("l.o", "libL.so");
    case.compile(
        &[],
        "a.c",
        "#include <stdio.h>\nint v = 2;\n__attribute__((constructor)) static void c(void) { puts(\"ctor A\"); }\n",
    );
    case.ar("libA.a", &["a.o"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    case.compile(
        &["-flto"],
        "n.c",
        "#include <stdio.h>\nextern int v;\nlong unused_n(void) { return v; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor N\"); }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-lA", "-Wl,--as-needed", "-lL", "n.o", "-Wl,--no-as-needed"];
    let expected = ("ctor N\nctor A\nL\n".to_owned(), vec!["libL.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the post-plugin rescan of libA.a extracts a.o for n.o's v"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// using a static library whose extracted member has an optional (weak)
/// hook that an earlier member of the same archive and a later shared
/// library both define; round-25 archive-chronology fuzzer seed 250526
/// (`-shared`, `--require-defined`), reduced; also an earlier separate
/// archive, `--no-as-needed`, `-u` and clang's LLVMgold).
///
/// GNU ld's post-plugin archive rescan extracts a member for a name that a
/// later shared library defines (the round-23 rule of
/// `gnu_post_plugin_rescan_extracts_an_archive_member_for_a_later_shared_definition`)
/// also when the only reference is weak and came from a member extracted
/// after the defining member was passed. In `gcc -flto m.o -L. -lA -lL`
/// (IR `m.o` calls `g`; `libA.a` holds `h.o` (defines `h` beside a
/// constructor) then `g.o` (defines `g`, weakly references `h`, calls `k`);
/// `libL.so` defines `h` and `k`), GNU ld 2.44 extracts `h.o` on the
/// rescan: the program prints `ctor g`, `ctor h`, `A:h` and exports `h`.
/// bald's GNU personality leaves `h.o` out and binds `h` to the library
/// (`ctor g`, `L:h`). Without `-flto`, with the weak reference in a
/// command-line object, with `h.o` after `g.o`, or with no library
/// definition of `h` both linkers agree; with a strong reference both
/// extract `h.o`.
/// Likely: crates/bald-input-rank / crates/bald-resolve-scan-order
/// (`rescan_after_plugin` counts only strong actual references as rescan
/// demand for a shared-defined name; the round-8 regression-repair gnu-rescan
/// record (`git show 431a45deb:scripts/results/regression-repairs-2026-11-07-round8`) records a related unmatched case for an IR
/// object's weak reference, not for a native member's).
#[test]
fn gnu_post_plugin_rescan_extracts_a_member_for_a_weak_reference_to_a_shared_definition() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-fPIC"],
        "l.c",
        "const char *h(void) { return \"L:h\"; }\nconst char *k(void) { return \"L:k\"; }\n",
    );
    case.shared("l.o", "libL.so");
    case.compile(
        &[],
        "h.c",
        "#include <stdio.h>\nconst char *h(void) { return \"A:h\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor h\"); }\n",
    );
    case.compile(
        &[],
        "g.c",
        "#include <stdio.h>\nextern const char *h(void) __attribute__((weak));\nconst char *k(void);\n\
         const char *g(void) { return h ? h() : k(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor g\"); }\n",
    );
    case.ar("libA.a", &["h.o", "g.o"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *g(void);\nint main(void) { puts(g()); return 0; }\n",
    );
    let args = ["-flto", "m.o", "-L.", "-Wl,--as-needed", "-lA", "-lL", "-Wl,--no-as-needed"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "ctor g\nctor h\nA:h\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "ctor g\nctor h\nA:h\n", "the post-plugin rescan of libA.a extracts h.o");
    let direct = ["-flto", "m.o", "g.o", "-L.", "-Wl,--as-needed", "-lA", "-lL", "-Wl,--no-as-needed"];
    if case.reference() {
        case.link("ref", "direct-ref.out", &direct);
        assert_eq!(case.run("direct-ref.out"), "ctor g\nL:h\n");
    }
    case.link("bald", "direct.out", &direct);
    assert_eq!(case.run("direct.out"), "ctor g\nL:h\n", "a command-line weak reference remains optional");
    if case.reference() {
        case.ar("libG.a", &["g.o"]);
        case.ar("libH.a", &["h.o"]);
        let separate = ["-flto", "m.o", "-L.", "-Wl,--no-as-needed", "-lG", "-lH", "-lL"];
        case.link("ref", "separate-ref.out", &separate);
        case.link("bald", "separate.out", &separate);
        assert_eq!(case.run("separate.out"), case.run("separate-ref.out"), "a separate later archive");
        // Inputs in a group share one scan rank; their actual read positions
        // must still distinguish a later DSO from an already bound provider.
        for (tag, libraries) in [("forward", ["-lA", "-lL"]), ("backward", ["-lL", "-lA"])] {
            let grouped = [
                "-flto",
                "m.o",
                "-L.",
                "-Wl,--no-as-needed,--start-group",
                libraries[0],
                libraries[1],
                "-Wl,--end-group",
            ];
            let reference = format!("{tag}-ref.out");
            let bald = format!("{tag}-bald.out");
            case.link("ref", &reference, &grouped);
            case.link("bald", &bald, &grouped);
            assert_eq!(case.run(&bald), case.run(&reference), "{tag} grouped weak reference");
        }
    }
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// linked against two static libraries with constructors, where a member of
/// the second library needs a `-ffat-lto-objects` member of the first one
/// that only GNU ld's post-plugin archive rescan extracts; round-22 ELF
/// repair fuzzer seeds 80008 (AArch64, GNU ld 2.44 cross) and 80073
/// (x86-64 `-shared`), which matched GNU ld in round 23 and now differ in
/// constructor order; reduced; also a native or IR `o0.o` and `-O2`).
///
/// GNU ld inserts a member found by the post-plugin rescan beside the
/// members it loaded from that archive earlier (the round-22 rule of
/// `gnu_post_plugin_rescan_member_joins_its_archives_earlier_members`); a
/// fat LTO member extracted then is no longer claimed by the plugin and
/// is placed the same way as a native one. With IR `o0.o` calling `m_a01`
/// and `m_a20`, `libL2.a` = `a20.o`, `a21.o` (fat LTO, constructor
/// `ctor a21`) and `libL0.a` = `a01.o` (constructor `ctor a01`, calls
/// `m_a21`), `gcc -flto o0.o libL2.a libL0.a`: GNU ld 2.44 prints
/// `ctor a21`, `ctor a01`. bald's GNU personality appends `a21.o` after
/// `a01.o` and prints `ctor a01`, `ctor a21`, so static constructors run
/// in a different order. With a native `a21.o` (the round-22 test) both
/// print `ctor a21` first.
/// Likely: crates/bald-elf-archive-prepare/src/retained.rs /
/// crates/bald-elf-archive-prepare/src/lib.rs (rescan placement handles
/// native rescan members but appends a fat IR member's native code after
/// the pre-plugin reads; 5cfda7ca2 and d1e5b7f67 touched this crate since
/// round 23).
#[test]
fn gnu_post_plugin_rescan_fat_lto_member_joins_its_archives_earlier_members() {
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
        &["-flto", "-ffat-lto-objects"],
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
    assert_eq!(case.run("bald.out"), "ctor a21\nctor a01\n", "the rescanned fat a21.o joins libL2.a's members");
}
