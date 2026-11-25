#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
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

/// A scratch directory with `bald/` (bald as `ld`, `ld.bfd` and `ld.lld`)
/// and, when the references are installed, `ref/` (GNU ld 2.44 as `ld` and
/// `ld.bfd`, LLD 23 as `ld.lld`).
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
        for name in ["ld", "ld.bfd", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join(name)).unwrap();
        }
        if gnu_ld().is_file() {
            for name in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join(name)).unwrap();
            }
        }
        std::os::unix::fs::symlink(reference_lld_path(Flavor::LdLld), dir.join("ref").join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Write `file` and compile it with `<compiler> -O0 <flags> -c`.
    fn compile(&self, compiler: &str, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(Command::new(compiler).arg("-O0").args(flags).args(["-c", file]).current_dir(&self.dir), compiler);
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        ok(Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir), "ar");
    }

    /// Link with `driver` through `<linker>/ld` (GNU personality; clang gets
    /// `-fuse-ld=bfd`) or `<linker>/ld.lld` (`lld`), then run the program.
    fn link_and_run(&self, driver: &str, linker: &str, lld: bool, args: &[&str]) -> Result<String, String> {
        let exe = format!("{linker}{}.out", if lld { "-lld" } else { "" });
        let mut command = Command::new(driver);
        if lld {
            command.arg("-fuse-ld=lld").arg(format!("--ld-path={}", self.dir.join(linker).join("ld.lld").display()));
        } else {
            if driver.starts_with("clang") {
                command.arg("-fuse-ld=bfd");
            }
            command.arg(format!("-B{}/", self.dir.join(linker).display()));
        }
        let out = command.args(["-o", &exe]).args(args).env("BALD_CACHE", "0").current_dir(&self.dir).output().unwrap();
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let run = Command::new(self.dir.join(&exe)).current_dir(&self.dir).output().unwrap();
        Ok(String::from_utf8_lossy(&run.stdout).into_owned())
    }

    fn reference_gnu(&self) -> bool {
        gnu_ld().is_file()
    }
}

fn have_llvmgold() -> bool {
    let ok = Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
        || Command::new("llvm-config").arg("--libdir").output().is_ok_and(|output| {
            output.status.success()
                && Path::new(String::from_utf8_lossy(&output.stdout).trim()).join("LLVMgold.so").exists()
        });
    if !ok {
        eprintln!("skipping: LLVMgold unavailable");
    }
    ok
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

/// GNU ld places archive members in the order it extracts them: `main.o` needs
/// `m_a13`, so `libC.a(a13.o)` is loaded first and its reference then loads
/// `a12.o`. Their `.init_array` entries follow that order and GNU ld 2.44
/// prints `ctor a13`, `ctor a12` (LLD 23 does too, and bald agrees for a native
/// `main.o` and in its ld.lld personality). Same on i386 (`-m32`), with thin
/// archives and with clang full/thin LTO driving GNU mode.
#[test]
fn gnu_lto_link_keeps_native_archive_members_in_extraction_order() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.compile(
        "gcc",
        &[],
        "a12.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"ctor a12\"); }\n\
         long m_a12(void) { return 1; }\n",
    );
    case.compile(
        "gcc",
        &[],
        "a13.c",
        "#include <stdio.h>\nlong m_a12(void);\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a13\"); }\n\
         long m_a13(void) { return 12 + m_a12(); }\n",
    );
    case.ar("libC.a", &["a12.o", "a13.o"]);
    case.compile("gcc", &["-flto"], "main.c", "long m_a13(void);\nint main(void) { return m_a13() != 13; }\n");
    let args = ["-flto", "main.o", "libC.a"];
    let expected = "ctor a13\nctor a12\n";
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok(expected), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok(expected),
        "archive members must keep their extraction order (a13.o, then a12.o) beside LTO output"
    );
}

/// GNU ld keeps the first COMDAT group it loads. In `main.o --start-group
/// libL1.a libL0.a o1.o --end-group`, `o1.o` (native, `Tab<1>::v = 1`) is
/// loaded on the first pass; only then does `libL0.a(a00.o)` need `a12`, and
/// the group rescan extracts `libL1.a(a12.o)`, whose IR carries the same
/// `Tab<1>::v` group (initialised to 12). GNU ld 2.44 keeps `o1.o`'s copy: the
/// program prints `1`. Projects whose translation units are built with
/// different flags (assertions, tuning, instrumentation) see the other copy of
/// their inline functions and template data. With a native `a12.o`, with `o1.o`
/// before the group, or in the ld.lld personality (LLD 23 also prints `1`),
/// bald agrees.
#[test]
fn gnu_group_rescan_ir_member_does_not_take_an_earlier_objects_comdat_group() {
    if !have(&["g++", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case.dir) {
        return;
    }
    case.write("tab.h", "template <int N> struct Tab { static int v; };\n");
    case.compile(
        "g++",
        &[],
        "main.cc",
        "#include <stdio.h>\nextern \"C\" int a00(void);\nint main(void) { printf(\"%d\\n\", a00()); return 0; }\n",
    );
    case.compile(
        "g++",
        &[],
        "o1.cc",
        "#include \"tab.h\"\ntemplate <int N> int Tab<N>::v = 1;\nint *o1_tab(void) { return &Tab<1>::v; }\n",
    );
    case.compile("g++", &[], "a00.cc", "extern \"C\" int a12(void);\nextern \"C\" int a00(void) { return a12(); }\n");
    case.compile(
        "g++",
        &["-flto"],
        "a12.cc",
        "#include \"tab.h\"\ntemplate <int N> int Tab<N>::v = 12;\nextern \"C\" int a12(void) { return Tab<1>::v; }\n",
    );
    case.ar("libL1.a", &["a12.o"]);
    case.ar("libL0.a", &["a00.o"]);
    let args = ["-flto", "main.o", "-Wl,--start-group", "libL1.a", "libL0.a", "o1.o", "-Wl,--end-group"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("g++", "ref", false, &args).as_deref(), Ok("1\n"), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("g++", "bald", false, &args).as_deref(),
        Ok("1\n"),
        "o1.o's Tab<1>::v group was loaded before the rescan extracted the IR member"
    );
}

/// GNU ld folds a positional PROVIDE while it opens the inputs, but the
/// expression's `m_a13` is not defined yet at the script's position, so `f0`
/// stays undefined while the archives are scanned: `libz.a(a00.o)` is extracted
/// for `main.o`'s reference (the map lists it "to satisfy reference by file
/// mains.o (f0)") and its constructor runs, while the final value of `f0` is
/// still the PROVIDE's (`m_a13`). GNU ld 2.44 prints `ctor a00` and `m_a13`.
/// With `m.o` before the script both linkers leave `libz.a` alone.
#[test]
fn gnu_provide_with_a_later_defined_value_still_lets_the_archive_member_load() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        "gcc",
        &[],
        "main.c",
        "#include <stdio.h>\nextern const char *f0(void);\nint main(void) { puts(f0()); return 0; }\n",
    );
    case.compile("gcc", &[], "m.c", "const char *m_a13(void) { return \"m_a13\"; }\n");
    case.compile(
        "gcc",
        &[],
        "a00.c",
        "#include <stdio.h>\nconst char *f0(void) { return \"a00\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a00\"); }\n",
    );
    case.ar("libz.a", &["a00.o"]);
    case.write("alias.ld", "PROVIDE(f0 = m_a13);\n");
    let args = ["main.o", "alias.ld", "m.o", "libz.a"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("ctor a00\nm_a13\n"), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("ctor a00\nm_a13\n"),
        "f0 is still undefined when libz.a is scanned, so a00.o must be loaded"
    );
}

/// In LLD a PROVIDE is considered whenever its name is in the symbol table and
/// not defined; a lazy archive symbol counts. `PROVIDE(f0 = m_a01)` therefore
/// records `m_a01` as a script reference, which extracts `liba.a(a.o)`; that
/// member defines `f0` itself, so the PROVIDE ends up inactive: LLD 23 links
/// (`f0` and `m_a01` are the member's) with the script before or after the
/// archive. The same happens when only a shared library defines the PROVIDE's
/// name: LLD 23 activates the PROVIDE, extracts `libm.a(m1.o)` for `m_a01` and
/// defines `f0` in the executable; bald refuses the link.
#[test]
fn lld_provide_of_a_lazy_name_extracts_the_member_its_expression_reads() {
    if !have(&["clang", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile("clang", &[], "main.c", "int main(void) { return 0; }\n");
    case.compile("clang", &[], "a.c", "const char *f0(void) { return \"a\"; }\nlong m_a01(void) { return 1; }\n");
    case.ar("liba.a", &["a.o"]);
    case.write("s.ld", "PROVIDE(f0 = m_a01);\n");
    for args in [["main.o", "liba.a", "s.ld"], ["main.o", "s.ld", "liba.a"]] {
        assert_eq!(case.link_and_run("clang", "ref", true, &args).as_deref(), Ok(""), "LLD 23 links {args:?}");
        let bald = case.link_and_run("clang", "bald", true, &args);
        assert_eq!(bald.as_deref(), Ok(""), "{args:?}: the PROVIDE's read of m_a01 must extract liba.a(a.o)");
    }
    // Seed 4471 (AArch64): the same with the PROVIDE's name defined only by
    // a shared library; LLD 23 defines `f0 = m_a01` in the executable.
    case.compile("clang", &["-fPIC"], "so.c", "const char *f0(void) { return \"so\"; }\n");
    ok(Command::new("clang").args(["-shared", "so.o", "-o", "libso.so"]).current_dir(&case.dir), "libso.so");
    case.compile("clang", &[], "m1.c", "long m_a01(void) { return 1; }\n");
    case.ar("libm.a", &["m1.o"]);
    let args = ["main.o", "libm.a", "s.ld", "-L.", "-lso", "-Wl,-rpath,."];
    assert_eq!(case.link_and_run("clang", "ref", true, &args).as_deref(), Ok(""), "LLD 23 links {args:?}");
    let bald = case.link_and_run("clang", "bald", true, &args);
    assert_eq!(bald.as_deref(), Ok(""), "the PROVIDE over libso.so's f0 must extract libm.a(m1.o)");
}

/// GNU ld drops the unused `--as-needed` library together with its references,
/// so nothing but the dropped library ever referenced `hook`: the PROVIDE stays
/// inactive, its expression is never evaluated and GNU ld 2.44 links (with
/// `board_hook` defined it writes no `hook` at all). With `--no-as-needed` both
/// linkers keep the library and evaluate the PROVIDE.
#[test]
fn gnu_dropped_as_needed_library_reference_does_not_activate_a_provide() {
    if !have(&["gcc"]) {
        return;
    }
    let case = Case::new();
    case.compile("gcc", &[], "main.c", "int main(void) { return 0; }\n");
    case.compile("gcc", &["-fPIC"], "s0.c", "extern int hook(void);\nint s0(void) { return hook(); }\n");
    ok(
        Command::new("gcc").args(["-shared", "s0.o", "-o", "libs0.so", "-Wl,-soname,libs0.so"]).current_dir(&case.dir),
        "libs0.so",
    );
    case.write("defaults.ld", "PROVIDE(hook = board_hook);\n");
    let args = ["main.o", "defaults.ld", "-L.", "-Wl,--as-needed", "-ls0", "-Wl,--no-as-needed"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok(""), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok(""),
        "only the dropped libs0.so references hook, so the PROVIDE must stay inactive"
    );
}

/// LLD 23 only reports a shared library's undefined reference when the symbol
/// is still a non-weak undefined after the link; the bitcode's weak declaration
/// of `m_a00` gives the symbol its weak binding, which LTO does not take back
/// even when it drops the only (dead) use, so LLD links (with native objects it
/// writes `m_a00` as a `WEAK UND` import).
#[test]
fn lld_weak_ir_reference_still_exempts_a_shared_library_undefined_after_lto() {
    if !have_llvmgold() || !have(&["clang"]) {
        return;
    }
    let case = Case::new();
    case.compile("clang", &[], "main.c", "int main(void) { return 0; }\n");
    case.compile("clang", &["-fPIC"], "s2.c", "extern long m_a00(void);\nlong s2(void) { return m_a00(); }\n");
    ok(
        Command::new("clang")
            .args(["-shared", "s2.o", "-o", "libs2.so", "-Wl,-soname,libs2.so"])
            .current_dir(&case.dir),
        "libs2.so",
    );
    case.compile(
        "clang",
        &["-flto"],
        "o1.c",
        "extern __attribute__((weak)) long m_a00(void);\nlong o1(void) { return m_a00 ? m_a00() : 0; }\n",
    );
    let args = ["-flto", "main.o", "-L.", "-ls2", "o1.o", "-Wl,-rpath,."];
    assert_eq!(case.link_and_run("clang", "ref", true, &args).as_deref(), Ok(""), "LLD 23");
    assert_eq!(
        case.link_and_run("clang", "bald", true, &args).as_deref(),
        Ok(""),
        "o1.o's weak m_a00 exempts libs2.so's undefined reference"
    );
}

/// LLD 23 extracts an archive member only for a symbol that is still undefined;
/// `api` is already defined by `libapi.so` when `libfb.a` is read, so
/// `libfb.a(fb.o)` stays out and the program prints `shared 7`. It matches LLD
/// when the bitcode has no COMDAT group (the same unit compiled as C), when no
/// archive member is extracted (`util.o` given as an object), and in the GNU
/// personality (GNU ld 2.44 and bald print `shared 7`).
#[test]
fn lld_lto_comdat_link_keeps_a_shared_library_definition_over_a_later_archive() {
    if !have_llvmgold() || !have(&["clang", "clang++", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        "clang",
        &[],
        "main.c",
        "#include <stdio.h>\nconst char *api(void);\nlong helper(void);\n\
         int main(void) { printf(\"%s %ld\\n\", api(), helper()); return 0; }\n",
    );
    case.compile("clang", &["-fPIC"], "api.c", "const char *api(void) { return \"shared\"; }\n");
    ok(
        Command::new("clang")
            .args(["-shared", "api.o", "-o", "libapi.so", "-Wl,-soname,libapi.so"])
            .current_dir(&case.dir),
        "libapi.so",
    );
    case.compile("clang", &[], "fb.c", "const char *api(void) { return \"fallback\"; }\n");
    case.compile("clang", &[], "helper.c", "long util(void);\nlong helper(void) { return util(); }\n");
    case.compile("clang", &[], "util.c", "long util(void) { return 7; }\n");
    case.ar("libfb.a", &["fb.o"]);
    case.ar("libutil.a", &["util.o"]);
    case.compile(
        "clang++",
        &["-flto"],
        "lto.cc",
        "__attribute__((noinline)) inline int twice(int x) { return 2 * x; }\nint lto_unit(int x) { return twice(x); }\n",
    );
    let args = ["-flto", "main.o", "-L.", "-lapi", "libfb.a", "lto.o", "helper.o", "libutil.a", "-Wl,-rpath,."];
    assert_eq!(case.link_and_run("clang", "ref", true, &args).as_deref(), Ok("shared 7\n"), "LLD 23");
    assert_eq!(
        case.link_and_run("clang", "bald", true, &args).as_deref(),
        Ok("shared 7\n"),
        "libapi.so defines api before libfb.a is read, so fb.o must stay out"
    );
}
