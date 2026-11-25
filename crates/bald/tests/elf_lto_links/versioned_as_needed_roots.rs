#![cfg(target_os = "linux")]
//! Round-25 audit of the GNU-personality LTO and library-demand rewrite
//! (5cfda7ca2: command roots for versioned `--as-needed` libraries, LTO
//! archive chronology), found by re-running the round-22/23 demand fuzz
//! seeds and by a new archive-chronology LTO fuzzer against GNU ld 2.44.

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

    /// `gcc -shared <args>` with the system linker.
    fn shared(&self, args: &[&str]) {
        ok(Command::new("gcc").arg("-shared").args(args).current_dir(&self.dir), "gcc -shared");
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
/// linked with `-u f` against a symbol-versioned `--as-needed` library and a
/// later, always-needed unversioned library that also defines `f`; round-22
/// demand fuzzer seeds 61267 (AArch64, the later library needed for another
/// function) and 61260 (RISC-V, the later library named through a `GROUP`
/// script after `--no-as-needed`), which matched GNU ld in round 23 and
/// diverge after 5cfda7ca2; also clang's LLVMgold).
///
/// GNU ld lets the IR reference to `f` bind the later needed library's plain
/// `f` here: the `-u` root does not make the earlier `--as-needed` library's
/// `f@@L1_1` needed once a needed library supplies `f`. In
/// `gcc -flto -Wl,-u,f m.o -L. -Wl,--as-needed -lL1 -Wl,--no-as-needed -lL0`
/// (IR `m.o` calls `f`; `libL1.so` defines `f@@L1_1`; `libL0.so` defines
/// `f`), GNU ld 2.44 writes only `NEEDED libL0.so` and the program prints
/// `L0`. bald's GNU personality also keeps `libL1.so`, imports `f@L1_1` and
/// the program prints `L1`. Without `-u`, without `-flto`, or with
/// `--as-needed` still in effect for `-lL0` (where GNU ld keeps `libL1.so`
/// alone, the round-23 rule) both linkers agree.
/// Likely: crates/bald-resolve-extract-worklist/src/held.rs
/// (`rooted_ir_libraries`, 5cfda7ca2: the root is treated as regular demand
/// for the first versioned `--as-needed` provider without checking for a
/// later needed library's definition).
#[test]
fn gnu_undefined_root_beside_ir_reference_binds_a_later_needed_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("L1.map", "L1_1 { global: *; };\n");
    case.compile(&["-fPIC"], "l1.c", "const char *f(void) { return \"L1\"; }\n");
    case.compile(&["-fPIC"], "l0.c", "const char *f(void) { return \"L0\"; }\n");
    case.shared(&["l1.o", "-Wl,--version-script=L1.map", "-Wl,-soname,libL1.so", "-o", "libL1.so"]);
    case.shared(&["l0.o", "-Wl,-soname,libL0.so", "-o", "libL0.so"]);
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nint main(void) { puts(f()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL1", "-Wl,--no-as-needed", "-lL0"];
    let expected = ("L0\n".to_owned(), vec!["libL0.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the needed libL0.so supplies f; the -u root does not retain libL1.so"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// calling two functions of a shared library, one of which a later static
/// library also defines, linked with `-Wl,-u,<that function>`; Ubuntu's gcc
/// passes `--as-needed` by default; round-25 archive-chronology fuzzer seed
/// 250001, reduced; also `-ffat-lto-objects`, `-no-pie` and clang's
/// LLVMgold).
///
/// When an IR object's reference to another name already makes the
/// `--as-needed` library needed in GNU ld's first pass, that library's
/// definition settles the command-line root too, so the later archive
/// member is not extracted. In `gcc -flto -Wl,-u,f m.o -L. -lL -lA` (IR
/// `m.o` calls `f` and `g`; `libL.so` defines both; `libA.a(a.o)` defines
/// `f` beside a constructor), GNU ld 2.44 leaves `a.o` out and the program
/// prints `L Lg`. bald's GNU personality extracts `a.o`, so the program
/// prints `ctor A`, `A`, `Lg`. Without the reference to `g` both linkers
/// extract `a.o` (the round-22 rule of
/// `gnu_undefined_root_beside_ir_demand_extracts_the_member_after_an_as_needed_library`);
/// without `-u`, without `-flto` or with `--no-as-needed` both agree on `L`.
/// Likely: crates/bald-resolve-extract-worklist/src/held.rs
/// (`command_ir_roots` / `queue_script_seeds`: a command root beside IR
/// demand is kept unsettled by a library retained by IR, even when other IR
/// demand made that library needed before the archive).
#[test]
fn gnu_undefined_root_is_settled_by_a_library_needed_for_other_ir_demand() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\nconst char *g(void) { return \"Lg\"; }\n");
    case.shared(&["l.o", "-Wl,-soname,libL.so", "-o", "libL.so"]);
    case.compile(
        &[],
        "a.c",
        "#include <stdio.h>\nconst char *f(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor A\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&case.dir), "ar");
    case.compile(
        &["-flto"],
        "m.c",
        "#include <stdio.h>\nconst char *f(void);\nconst char *g(void);\n\
         int main(void) { puts(f()); puts(g()); return 0; }\n",
    );
    let args = ["-flto", "-Wl,-u,f", "m.o", "-L.", "-Wl,--as-needed", "-lL", "-lA", "-Wl,--no-as-needed"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "L\nLg\n", "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "L\nLg\n", "libL.so, needed for g, settles the -u root before libA.a");
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose native helper object, listed after the libraries as in
/// `gcc -flto main.o -lfoo libbar.a helper.o`, calls a function that both an
/// `--as-needed` shared library (Ubuntu's gcc default) and the later static
/// library define; round-25 archive-chronology fuzzer seed 250091 (RISC-V,
/// GNU ld 2.44 cross), reduced; also x86-64, `--gc-sections` and clang's
/// LLVMgold).
///
/// Without LTO GNU ld refuses this link (the reference is read after both
/// providers). With a claimed IR file it rescans the inputs from the first
/// claimed file once the plugin has added its objects, in command-line
/// order, so the shared library, reopened first, supplies the name. In
/// `gcc -flto m.o -L. -lL -lA n.o` (IR `m.o` calls `n`; native `n.o`
/// defines `n` calling `f`; `libL.so` defines `f`; `libA.a(a.o)` defines `f`
/// beside a constructor), GNU ld 2.44 writes `NEEDED libL.so`, leaves `a.o`
/// out and the program prints `L`. bald's GNU personality extracts `a.o`
/// (its lenient backward archive extraction) and drops `libL.so`: the
/// program prints `ctor A`, `A`. With an IR `n.o` or with `--no-as-needed`
/// both linkers print `L`.
/// Likely: crates/bald-resolve-scan-order / crates/bald-resolve-extract-demand
/// (the post-plugin rescan reopens earlier `--as-needed` libraries only for
/// IR references, so a native reference read after the archive falls back
/// to backward extraction).
#[test]
fn gnu_post_plugin_rescan_reopens_an_as_needed_library_before_a_later_archive() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-fPIC"], "l.c", "const char *f(void) { return \"L\"; }\n");
    case.shared(&["l.o", "-Wl,-soname,libL.so", "-o", "libL.so"]);
    case.compile(
        &[],
        "a.c",
        "#include <stdio.h>\nconst char *f(void) { return \"A\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor A\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&case.dir), "ar");
    case.compile(&[], "n.c", "#include <stdio.h>\nconst char *f(void);\nvoid n(void) { puts(f()); }\n");
    case.compile(&["-flto"], "m.c", "void n(void);\nint main(void) { n(); return 0; }\n");
    let args = ["-flto", "m.o", "-L.", "-Wl,--as-needed", "-lL", "-lA", "n.o", "-Wl,--no-as-needed"];
    let expected = ("L\n".to_owned(), vec!["libL.so".to_owned()]);
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!((case.run("ref.out"), case.needed("ref.out")), expected, "GNU ld 2.44");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(
        (case.run("bald.out"), case.needed("bald.out")),
        expected,
        "the post-plugin rescan reopens libL.so before libA.a"
    );
}
