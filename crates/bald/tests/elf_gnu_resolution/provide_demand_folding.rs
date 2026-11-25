#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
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
/// and `ref/` (GNU ld 2.44 as `ld`/`ld.bfd` when installed, LLD 23 as
/// `ld.lld`).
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

    fn compile(&self, compiler: &str, flags: &[&str], file: &str, out: &str, text: &str) {
        self.write(file, text);
        ok(
            Command::new(compiler).arg("-O1").args(flags).args(["-c", file, "-o", out]).current_dir(&self.dir),
            compiler,
        );
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        ok(Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir), "ar");
    }

    /// Link with `driver` through `<linker>/ld` (GNU personality) or
    /// `<linker>/ld.lld` (`lld`), then run the program.
    fn link_and_run(&self, driver: &str, linker: &str, lld: bool, args: &[&str]) -> Result<String, String> {
        let exe = format!("{linker}{}.out", if lld { "-lld" } else { "" });
        let mut command = Command::new(driver);
        if lld {
            command.arg("-fuse-ld=lld").arg(format!("--ld-path={}", self.dir.join(linker).join("ld.lld").display()));
        } else {
            command.arg(format!("-B{}/", self.dir.join(linker).display()));
        }
        let out = command.args(["-o", &exe]).args(args).env("BALD_CACHE", "0").current_dir(&self.dir).output().unwrap();
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let run = Command::new(self.dir.join(&exe))
            .env("LD_LIBRARY_PATH", &self.dir)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        if !run.status.success() {
            return Err(format!("{exe} exited with {}", run.status));
        }
        Ok(String::from_utf8_lossy(&run.stdout).into_owned())
    }

    fn reference_gnu(&self) -> bool {
        gnu_ld().is_file()
    }

    fn provide_default(&self, main_flags: &[&str]) {
        self.compile(
            "gcc",
            main_flags,
            "main.c",
            "main.o",
            "#include <stdio.h>\nextern const char *f0(void);\nint main(void) { puts(f0()); return 0; }\n",
        );
        self.compile("gcc", &[], "m.c", "m.o", "const char *m_a13(void) { return \"m_a13\"; }\n");
        self.compile(
            "gcc",
            &[],
            "a00.c",
            "a00.o",
            "#include <stdio.h>\nconst char *f0(void) { return \"a00\"; }\n\
             __attribute__((constructor)) static void c(void) { puts(\"ctor a00\"); }\n",
        );
        self.ar("libz.a", &["a00.o"]);
        self.write("alias.ld", "PROVIDE(f0 = m_a13);\n");
    }
}

fn have_gcc_lto(case: &Case) -> bool {
    case.write("probe.c", "int probe(void) { return 0; }\n");
    let ok = Command::new("gcc")
        .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
        .current_dir(&case.dir)
        .output()
        .is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

/// GNU ld treats the IR object's reference to `f0` like a native one: the
/// PROVIDE is active at its script position, `libz.a(a00.o)` is still
/// extracted for `f0` and its constructor runs, and the final `f0` is the
/// PROVIDE's `m_a13`. GNU ld 2.44 prints `ctor a00` and `m_a13`, exactly as
/// for a native `main.o`.
#[test]
fn gnu_lto_reference_before_a_provide_keeps_the_provide_value() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !have_gcc_lto(&case) {
        return;
    }
    case.provide_default(&["-flto"]);
    let args = ["-O1", "-flto", "main.o", "alias.ld", "m.o", "libz.a"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("ctor a00\nm_a13\n"), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("ctor a00\nm_a13\n"),
        "an IR reference to f0 before the script activates the PROVIDE like a native one"
    );
}

/// GNU ld 2.44 prints `ctor a00` and `m_a13` (also with the PROVIDE outside
/// the `SECTIONS` block, or with `m_a13` in the same archive member as
/// `f0`). With the script after the archive both agree.
#[test]
fn gnu_insert_script_provide_before_an_archive_definition_keeps_its_value() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    case.provide_default(&[]);
    case.write(
        "ins.ld",
        "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n  PROVIDE(f0 = m_a13);\n}\nINSERT AFTER .text;\n",
    );
    let args = ["main.o", "-Wl,-T,ins.ld", "m.o", "libz.a"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("ctor a00\nm_a13\n"), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("ctor a00\nm_a13\n"),
        "the INSERT script's PROVIDE is folded at its position like an implicit script's"
    );
}

/// LLD 23 puts a shared library's undefined references, weak ones included,
/// in the symbol table, so `hook` is referenced and undefined and the
/// PROVIDE is used; its read of `board_hook` extracts `libbsp.a(bsp.o)`. LLD
/// links, exports `hook` and the program prints `hook 42`, `ctor bsp` and
/// `main` (also with the script after the libraries). board_hook : 0)` it
/// links but leaves `bsp.o` out, so the library sees no hook (`hook -1`).
#[test]
fn lld_shared_library_weak_reference_activates_a_provide() {
    if !have(&["clang", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        "clang",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n",
    );
    case.compile(
        "clang",
        &["-fPIC"],
        "s0.c",
        "s0.o",
        "#include <stdio.h>\nextern int hook(void) __attribute__((weak));\n\
         __attribute__((constructor)) static void c(void) { printf(\"hook %d\\n\", hook ? hook() : -1); }\n",
    );
    ok(
        Command::new("clang")
            .args(["-shared", "s0.o", "-o", "libs0.so", "-Wl,-soname,libs0.so"])
            .current_dir(&case.dir),
        "libs0.so",
    );
    case.compile(
        "clang",
        &[],
        "bsp.c",
        "bsp.o",
        "#include <stdio.h>\nint board_hook(void) { return 42; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor bsp\"); }\n",
    );
    case.ar("libbsp.a", &["bsp.o"]);
    case.write("defaults.ld", "PROVIDE(hook = board_hook);\n");
    let args = ["main.o", "defaults.ld", "-L.", "-ls0", "-lbsp"];
    assert_eq!(
        case.link_and_run("clang", "ref", true, &args).as_deref(),
        Ok("hook 42\nctor bsp\nmain\n"),
        "LLD 23 links {args:?}"
    );
    assert_eq!(
        case.link_and_run("clang", "bald", true, &args).as_deref(),
        Ok("hook 42\nctor bsp\nmain\n"),
        "libs0.so's weak reference to hook activates the PROVIDE, whose read extracts libbsp.a(bsp.o)"
    );
}

/// GNU ld folds the PROVIDE at its script position: `p2` is referenced and
/// undefined there and `t3` is defined, so the script defines `p2` before
/// `libs0.so` is opened; the library then satisfies no reference and
/// `--as-needed` drops it. GNU ld 2.44 binds `p2` to `t3` and writes no
/// `DT_NEEDED libs0.so` (with the script after the library, or with
/// `--no-as-needed`, it keeps the library).
#[test]
fn gnu_provide_defined_before_an_as_needed_library_leaves_it_unneeded() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p2(void);\nint main(void) { puts(\"main\"); p2(); return 0; }\n",
    );
    case.compile("gcc", &[], "a00.c", "a00.o", "#include <stdio.h>\nvoid t3(void) { puts(\"t3@a00\"); }\n");
    case.compile("gcc", &["-fPIC"], "s0.c", "s0.o", "#include <stdio.h>\nvoid p2(void) { puts(\"p2@s0\"); }\n");
    ok(
        Command::new("gcc").args(["-shared", "s0.o", "-o", "libs0.so", "-Wl,-soname,libs0.so"]).current_dir(&case.dir),
        "libs0.so",
    );
    case.write("defaults.ld", "PROVIDE(p2 = t3);\n");
    let args = ["main.o", "a00.o", "defaults.ld", "-L.", "-Wl,--as-needed", "-ls0", "-Wl,--no-as-needed"];
    let needed = |linker: &str| {
        let run = case.link_and_run("gcc", linker, false, &args);
        let dynamic =
            ok(Command::new("readelf").args(["-dW", &format!("{linker}.out")]).current_dir(&case.dir), "readelf");
        (run, String::from_utf8_lossy(&dynamic.stdout).contains("[libs0.so]"))
    };
    if case.reference_gnu() {
        assert_eq!(needed("ref"), (Ok("main\nt3@a00\n".to_string()), false), "GNU ld 2.44 drops libs0.so");
    }
    assert_eq!(
        needed("bald"),
        (Ok("main\nt3@a00\n".to_string()), false),
        "the PROVIDE defines p2 before libs0.so is opened, so --as-needed must drop libs0.so"
    );
}

/// GNU ld drops the unused `libs0.so` with its references, keeps `libs1.so`
/// for `main.o`'s call of `t1`, and the PROVIDE's read of `t1` is satisfied
/// by that library, so `libbase.a(b.o)` is never extracted: GNU ld 2.44
/// prints `main`, `t1@so` twice (the same without `libs0.so`, or with
/// `--no-as-needed`, where bald agrees).
#[test]
fn gnu_provide_read_after_a_dropped_library_uses_the_retained_library_definition() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p1(void);\nextern void t1(void);\n\
         int main(void) { puts(\"main\"); p1(); t1(); return 0; }\n",
    );
    case.compile(
        "gcc",
        &["-fPIC"],
        "s0.c",
        "s0.o",
        "extern void t1(void) __attribute__((weak));\nvoid use_s0(void) { if (t1) t1(); }\n",
    );
    case.compile("gcc", &["-fPIC"], "s1.c", "s1.o", "#include <stdio.h>\nvoid t1(void) { puts(\"t1@so\"); }\n");
    for lib in ["s0", "s1"] {
        ok(
            Command::new("gcc")
                .args([
                    "-shared",
                    &format!("{lib}.o"),
                    "-o",
                    &format!("lib{lib}.so"),
                    &format!("-Wl,-soname,lib{lib}.so"),
                ])
                .current_dir(&case.dir),
            lib,
        );
    }
    case.compile(
        "gcc",
        &[],
        "b.c",
        "b.o",
        "#include <stdio.h>\nvoid t1(void) { puts(\"t1@ar\"); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor b\"); }\n",
    );
    case.ar("libbase.a", &["b.o"]);
    case.write("defaults.ld", "PROVIDE(p1 = t1);\n");
    let args = ["main.o", "-L.", "-Wl,--as-needed", "-ls0", "defaults.ld", "-ls1", "libbase.a", "-Wl,--no-as-needed"];
    if case.reference_gnu() {
        assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("main\nt1@so\nt1@so\n"), "GNU ld 2.44");
    }
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("main\nt1@so\nt1@so\n"),
        "libs1.so defines t1 before libbase.a, so the PROVIDE's read must not extract libbase.a(b.o)"
    );
}
