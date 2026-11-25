#![cfg(target_os = "linux")]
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

    /// Write `file` and compile it with `gcc <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        std::fs::write(self.dir.join(file), text).unwrap();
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

    /// Run `program`.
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

/// GNU ld extracts an archive member only for a symbol that is still undefined.
/// In `gcc -flto -Wl,-u,f1 main.o libir.a libnat.a over.o`, `-u f1` extracts
/// `libir.a(ir.o)` (bitcode, weak `f1`), so `f1` is defined when `libnat.a` is
/// read and its member (weak `f1` plus a constructor) stays out; `over.o`'s
/// strong `f1` then overrides the IR default. GNU ld 2.44 runs no `ctor nat`.
/// With a reference from `main.o` instead of `-u`, without `over.o`, with a
/// strong IR definition, with `over.o`'s definition weak, without `-flto`, or
/// in the ld.lld personality (LLD 23), bald agrees.
#[test]
fn gnu_undefined_root_satisfied_by_a_preempted_ir_member_extracts_no_later_member() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&[], "main.c", "int main(void) { return 0; }\n");
    case.compile(&["-flto"], "ir.c", "__attribute__((weak)) const char *f1(void) { return \"ir\"; }\n");
    case.compile(
        &[],
        "nat.c",
        "#include <stdio.h>\n__attribute__((weak)) const char *f1(void) { return \"nat\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor nat\"); }\n",
    );
    case.compile(&[], "over.c", "const char *f1(void) { return \"over\"; }\n");
    case.ar("libir.a", &["ir.o"]);
    case.ar("libnat.a", &["nat.o"]);
    let args = ["-flto", "-Wl,-u,f1", "main.o", "libir.a", "libnat.a", "over.o"];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "", "GNU ld 2.44 leaves libnat.a(nat.o) out");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "", "f1 is defined when libnat.a is read: nat.o must stay out");
}

/// After the LTO plugin has added its objects GNU ld rescans the archives, and
/// the rescan extracts members for every undefined symbol, including the
/// non-weak references of the shared libraries already loaded: in `gcc -flto
/// -shared plugin.o libhelp.a -lneeds -o libplugin.so`, where `libneeds.so`
/// calls `helper` and `libhelp.a(help.o)` defines it, GNU ld 2.44 extracts
/// `help.o` and `libplugin.so` defines and exports `helper` (without any IR
/// input it does not, and the reference stays undefined). A program linked
/// against `libplugin.so` and `libneeds.so` then prints `42`. Any definition in
/// the member that a shared library also provides is likewise left bound to the
/// shared library instead of the member.
#[test]
fn gnu_shared_post_plugin_rescan_extracts_a_member_for_a_shared_library_reference() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(&["-flto", "-fPIC"], "plugin.c", "int plugin_entry(void) { return 1; }\n");
    case.compile(&["-fPIC"], "help.c", "int helper(void) { return 42; }\n");
    case.ar("libhelp.a", &["help.o"]);
    case.compile(&["-fPIC"], "needs.c", "int helper(void);\nint needs(void) { return helper(); }\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "needs.o", "-o", "libneeds.so", "-Wl,-soname,libneeds.so"])
            .current_dir(&case.dir),
        "libneeds.so",
    );
    case.compile(
        &[],
        "main.c",
        "#include <stdio.h>\nint needs(void);\nint main(void) { printf(\"%d\\n\", needs()); return 0; }\n",
    );
    let program = |linker: &str| {
        let library = format!("lib{linker}.so");
        case.link(
            linker,
            &library,
            &["-flto", "-shared", "plugin.o", "libhelp.a", "-L.", "-Wl,--no-as-needed", "-lneeds"],
        );
        // The consumer is linked by the system linker against either library.
        let exe = format!("{linker}.out");
        ok(
            Command::new("gcc")
                .args(["-o", &exe, "main.o", "-L.", "-Wl,--allow-shlib-undefined", "-Wl,--no-as-needed"])
                .args([format!("-l{linker}"), "-lneeds".to_owned()])
                .current_dir(&case.dir),
            "consumer link",
        );
        case.run(&exe)
    };
    if case.reference() {
        assert_eq!(program("ref"), "42\n", "GNU ld 2.44 extracts libhelp.a(help.o) for libneeds.so");
    }
    assert_eq!(program("bald"), "42\n", "the post-plugin rescan must extract help.o for libneeds.so's helper");
}

/// GNU ld writes an undefined dynamic symbol as `STB_WEAK` when every reference
/// left in the real objects is weak; the IR symbol table's strong reference
/// from code that LTO removed does not count. With `main.o` (`extern int
/// opt(void) __attribute__((weak))`, called when non-null), `u.o` (an unused
/// `unused_caller` calling `opt`) and `-ls` defining `opt`, GNU ld 2.44 imports
/// `opt` as `WEAK UND`, so the program still starts against a `libs.so` without
/// `opt` and prints `-1`. Without `-flto` both write `GLOBAL` (the strong
/// reference survives) and without `u.o` both write `WEAK`. LLD 23 takes the
/// binding from the IR symbol table, and bald's ld.lld personality agrees with
/// it.
#[test]
fn gnu_weak_reference_left_after_lto_stays_a_weak_dynamic_import() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-flto"],
        "main.c",
        "#include <stdio.h>\nextern int opt(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d\\n\", opt ? opt() : -1); return 0; }\n",
    );
    case.compile(&["-flto"], "u.c", "int opt(void);\nint unused_caller(void) { return opt(); }\n");
    let shared = |source: &str| {
        std::fs::write(case.dir.join("s.c"), source).unwrap();
        ok(
            Command::new("gcc")
                .args(["-fPIC", "-shared", "s.c", "-o", "libs.so", "-Wl,-soname,libs.so"])
                .current_dir(&case.dir),
            "libs.so",
        );
    };
    shared("int opt(void) { return 7; }\n");
    let args = ["-flto", "-O2", "main.o", "u.o", "-L.", "-ls", "-Wl,-rpath,."];
    if case.reference() {
        case.link("ref", "ref.out", &args);
    }
    case.link("bald", "bald.out", &args);
    // The program must keep running when the library drops the optional API.
    shared("int other(void) { return 0; }\n");
    if case.reference() {
        assert_eq!(case.run("ref.out"), "-1\n", "GNU ld 2.44 imports opt as WEAK UND");
    }
    assert_eq!(case.run("bald.out"), "-1\n", "opt has only a weak reference left after LTO");
}

/// GNU ld counts an IR object's non-weak reference as `--as-needed` demand only
/// while the IR file is the symbol's recorded referrer; a later weak reference
/// from a regular object takes that place, so when the library is read the name
/// has only a weak regular reference and the library does not satisfy it. In
/// `gcc -flto main.o wref.o --as-needed -ls libL.a` (IR `main.o` reads `v1`,
/// native `wref.o` takes `&v1` of a weak declaration, `libs.so` defines `v1 =
/// 1`, `libL.a(l.o)` defines `v1 = 2`), `v1` is still undefined when `libL.a`
/// is scanned, `l.o` is extracted and GNU ld 2.44 prints `v1=2`. With
/// `--no-as-needed`, with a strong reference in `wref.o`, with `wref.o` after
/// `-ls`, or without `-flto`, both linkers print `v1=1`.
#[test]
fn gnu_native_weak_reference_after_ir_demand_leaves_an_as_needed_library_unneeded() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        &["-flto"],
        "main.c",
        "#include <stdio.h>\nextern int v1;\nint main(void) { printf(\"v1=%d\\n\", v1); return 0; }\n",
    );
    case.compile(&[], "wref.c", "extern int v1 __attribute__((weak));\nint *pv(void) { return &v1; }\n");
    case.compile(&["-fPIC"], "s.c", "int v1 = 1;\n");
    ok(
        Command::new("gcc").args(["-shared", "s.o", "-o", "libs.so", "-Wl,-soname,libs.so"]).current_dir(&case.dir),
        "libs.so",
    );
    case.compile(&[], "l.c", "int v1 = 2;\n");
    case.ar("libL.a", &["l.o"]);
    let args = ["-flto", "main.o", "wref.o", "-L.", "-Wl,--as-needed", "-ls", "libL.a", "-Wl,-rpath,."];
    if case.reference() {
        case.link("ref", "ref.out", &args);
        assert_eq!(case.run("ref.out"), "v1=2\n", "GNU ld 2.44 extracts libL.a(l.o)");
    }
    case.link("bald", "bald.out", &args);
    assert_eq!(case.run("bald.out"), "v1=2\n", "libs.so does not satisfy v1 when it is read");
}
