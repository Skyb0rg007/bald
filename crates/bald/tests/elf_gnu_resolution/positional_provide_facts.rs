#![cfg(target_os = "linux")]
//! Round-23 audit of the GNU and ld.lld `PROVIDE` demand repairs (positional
//! PROVIDE facts across IR, shared references and later definitions), found
//! by a differential fuzzer over x86-64/aarch64/riscv64, static and
//! static-pie outputs, implicit, `INSERT` and complete `-T` scripts against
//! GNU ld 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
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
/// and `ref/` (GNU ld 2.44 as `ld`/`ld.bfd` when installed).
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
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Write `file` and compile it with `<compiler> -O1 <flags> -c -o <out>`.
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
        let _ = lld;
        command.arg(format!("-B{}/", self.dir.join(linker).display()));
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

    /// The round-20 `gnu_provide_with_a_later_defined_value_...` inputs:
    /// `main.c` calls `f0`, `m.c` defines `m_a13`, `a00.c` defines `f0` and
    /// has a constructor, and `alias.ld` is `PROVIDE(f0 = m_a13);`.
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

/// GNU ld 2.44's own default PIE script (`ld --verbose -pie`) with
/// `statement` added at the top of its `SECTIONS` block: the usual way a
/// hosted project ships a complete `-T` script of its own.
fn full_script(statement: &str) -> String {
    let out = ok(Command::new(gnu_ld()).args(["--verbose", "-pie"]), "ld --verbose");
    let text = String::from_utf8_lossy(&out.stdout);
    let body: Vec<&str> = text.split("==================================================").collect();
    assert!(body.len() >= 3, "ld --verbose prints its default script");
    let script: String =
        body[1].lines().filter(|line| !line.contains("SEARCH_DIR")).map(|line| format!("{line}\n")).collect();
    script.replacen("SECTIONS\n{\n", &format!("SECTIONS\n{{\n  {statement}\n"), 1)
}

/// Severity: runtime. Input: compiler-generated (the round-22 test
/// `gnu_insert_script_provide_before_an_archive_definition_keeps_its_value`
/// with a complete `-T` script, GNU ld's own default PIE script plus
/// `PROVIDE(f0 = m_a13);` at the top of `SECTIONS`, instead of an `INSERT`
/// script: `gcc main.o -Wl,-T,full.ld m.o libz.a`; round-23 PROVIDE fuzzer
/// seed 10004 (riscv64, `--as-needed` variant), reduced; aarch64 and
/// riscv64 GNU ld 2.44 behave the same).
///
/// GNU ld parses every `-T` script at its command-line position, so a full
/// script's `PROVIDE` is folded there just like an implicit or `INSERT`
/// script's: `f0` is referenced and undefined at that point, the PROVIDE
/// defines it as `m_a13`, and the later `libz.a(a00.o)` is still extracted
/// (its constructor runs) but does not supply `f0`. GNU ld 2.44 prints
/// `ctor a00` and `m_a13`. Likewise a following `--as-needed` library that
/// defines the PROVIDE'd name satisfies nothing and is dropped. bald's
/// round-22 repair records positional PROVIDE facts only for `INSERT`
/// scripts: with the full script it binds `f0` to `a00.o` (prints `a00`),
/// and in the `--as-needed` form (`gcc main.o o0.o -Wl,-T,full.ld
/// -Wl,--as-needed libs0.so`, `PROVIDE(p2 = t1)`) it keeps `libs0.so`
/// NEEDED and runs its constructor.
/// Likely: crates/bald-elf-provide-facts/src/positional.rs (`explicit`
/// filters on `script.insert()`, so a non-`INSERT` `-T` script's PROVIDEs
/// get no command-line position).
#[test]
fn gnu_full_t_script_provide_is_folded_at_its_command_line_position() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !case.reference_gnu() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    case.provide_default(&[]);
    case.write("full.ld", &full_script("PROVIDE(f0 = m_a13);"));
    let args = ["main.o", "-Wl,-T,full.ld", "m.o", "libz.a"];
    assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("ctor a00\nm_a13\n"), "GNU ld 2.44");
    let archive = case.link_and_run("gcc", "bald", false, &args);

    case.compile(
        "gcc",
        &[],
        "main2.c",
        "main2.o",
        "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n",
    );
    case.compile("gcc", &[], "o0.c", "o0.o", "extern void p2(void);\nvoid t1(void) {}\nvoid use_o0(void) { p2(); }\n");
    case.compile(
        "gcc",
        &["-fPIC"],
        "s0.c",
        "s0.o",
        "#include <stdio.h>\nvoid p2(void) {}\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s0\"); }\n",
    );
    ok(
        Command::new("gcc").args(["-shared", "s0.o", "-o", "libs0.so", "-Wl,-soname,libs0.so"]).current_dir(&case.dir),
        "libs0.so",
    );
    case.write("full2.ld", &full_script("PROVIDE(p2 = t1);"));
    let needed = |linker: &str| {
        let args = ["main2.o", "o0.o", "-Wl,-T,full2.ld", "-Wl,--as-needed", "libs0.so", "-Wl,--no-as-needed"];
        case.link_and_run("gcc", linker, false, &args).map(|run| {
            let exe = case.dir.join(format!("{linker}.out"));
            let dynamic = ok(Command::new("readelf").arg("-dW").arg(exe), "readelf");
            let libs0 = String::from_utf8_lossy(&dynamic.stdout).contains("[libs0.so]");
            format!("{run}libs0.so needed: {libs0}")
        })
    };
    let reference = needed("ref");
    assert_eq!(reference.as_deref(), Ok("main\nlibs0.so needed: false"), "GNU ld 2.44");
    assert_eq!(archive.as_deref(), Ok("ctor a00\nm_a13\n"), "the full -T script's PROVIDE is folded at its position");
    assert_eq!(needed("bald"), reference, "the PROVIDE defines p2 before the --as-needed libs0.so is opened");
}

fn have_gcc_lto(case: &Case) -> bool {
    case.write("probe.c", "int probe(void) { return 0; }\n");
    let probe =
        Command::new("gcc").args(["-O1", "-flto", "-c", "probe.c", "-o", "probe.o"]).current_dir(&case.dir).output();
    if probe.is_ok_and(|out| out.status.success()) {
        return true;
    }
    eprintln!("skipping: gcc -flto unavailable");
    false
}

/// Severity: runtime. Input: compiler-generated (a program calling `p2`,
/// an implicit script default `PROVIDE(p2 = t0);` whose `t0` lives in a
/// native board library, and a later `gcc -flto` library that also defines
/// `p2`: `gcc -flto main.o defaults.ld libbsp.a libfast.a`; clang `-flto`
/// through LLVMgold behaves the same; round-23 PROVIDE fuzzer seed 10021,
/// reduced).
///
/// GNU ld folds the PROVIDE at its script position: `p2` is referenced and
/// undefined there, so the script defines it as `t0`, and its read of `t0`
/// extracts `libbsp.a(bsp.o)`. The later IR member `libfast.a(fast.o)` does
/// not override that value. GNU ld 2.44 prints `t0@bsp` (as bald does when
/// `fast.o` is native, or when `t0` is in an object instead of an
/// archive). bald binds `p2` to the IR definition and prints `p2@fast`.
/// In the fuzzer's original form (an earlier `liba0.a` also defining `t0`,
/// a native `p2` definer that needs an IR member, and an unextracted member
/// with a weak `t0` reference) bald instead reopens `liba0.a` for the
/// PROVIDE's read and refuses the link with "duplicate symbol: t0", which
/// GNU ld 2.44 links (`t0@bsp`).
/// Likely: crates/bald-elf-provide-facts / crates/bald-link-lto (the
/// positional PROVIDE activation whose read is satisfied by archive
/// extraction is not carried into the plugin resolution and post-plugin
/// rescan).
#[test]
fn gnu_provide_read_from_an_archive_keeps_its_value_over_a_later_ir_member() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !case.reference_gnu() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    if !have_gcc_lto(&case) {
        return;
    }
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p2(void);\nint main(void) { puts(\"main\"); p2(); return 0; }\n",
    );
    case.compile("gcc", &[], "bsp.c", "bsp.o", "#include <stdio.h>\nvoid t0(void) { puts(\"t0@bsp\"); }\n");
    case.ar("libbsp.a", &["bsp.o"]);
    case.compile("gcc", &["-flto"], "fast.c", "fast.o", "#include <stdio.h>\nvoid p2(void) { puts(\"p2@fast\"); }\n");
    case.ar("libfast.a", &["fast.o"]);
    case.write("defaults.ld", "PROVIDE(p2 = t0);\n");
    let args = ["-flto", "main.o", "defaults.ld", "libbsp.a", "libfast.a"];
    assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("main\nt0@bsp\n"), "GNU ld 2.44");
    let value = case.link_and_run("gcc", "bald", false, &args);

    // The fuzzer's original shape: the same rule ends in a rejection.
    case.compile("gcc", &[], "a00.c", "a00.o", "#include <stdio.h>\nvoid t0(void) { puts(\"t0@a00\"); }\n");
    case.ar("liba0.a", &["a00.o"]);
    case.compile("gcc", &[], "a21.c", "a21.o", "extern void t2(void);\nvoid p2(void) { t2(); }\n");
    case.compile(
        "gcc",
        &[],
        "a22.c",
        "a22.o",
        "extern void t0(void) __attribute__((weak));\nvoid use_a22(void) { if (t0) t0(); }\n",
    );
    case.ar("liba2.a", &["a21.o", "a22.o"]);
    case.compile("gcc", &["-flto"], "b_t2.c", "b_t2.o", "void t2(void) {}\n");
    case.ar("libbase.a", &["b_t2.o"]);
    let args = ["-flto", "main.o", "liba0.a", "defaults.ld", "libbsp.a", "liba2.a", "libbase.a"];
    let original = case.link_and_run("gcc", "ref", false, &args);
    assert_eq!(original.as_deref(), Ok("main\nt0@bsp\n"), "GNU ld 2.44 links {args:?}");
    assert_eq!(value.as_deref(), Ok("main\nt0@bsp\n"), "a later IR member does not override the folded PROVIDE");
    assert_eq!(case.link_and_run("gcc", "bald", false, &args), original, "the PROVIDE's read does not reopen liba0.a");
}

/// Severity: wrong-output. Input: compiler-generated (the round-22 test
/// `gnu_provide_defined_before_an_as_needed_library_leaves_it_unneeded` with
/// the usual conditional default instead of a plain alias:
/// `PROVIDE(p2 = DEFINED(t3) ? t3 : t4);`, `gcc main.o a.o defaults.ld
/// -Wl,--as-needed -ls1` where `libs1.so` also defines `p2`; Ubuntu's GCC
/// passes `--as-needed` by default).
///
/// GNU ld folds the PROVIDE at its script position: `p2` is referenced and
/// undefined there, and the expression's operands (`DEFINED(t3)`, `t3`,
/// `t4`) are all evaluable, so the script defines `p2` before `libs1.so` is
/// opened; the library then satisfies no reference and `--as-needed` drops
/// it. GNU ld 2.44 binds `p2` to `t3` and writes no `DT_NEEDED libs1.so`,
/// exactly as for `PROVIDE(p2 = t3);` (which bald now matches). bald's
/// round-22 repair proves operand readiness only for "plain arithmetic"
/// (`positional::arithmetic_reads` returns `None` for any `DEFINED()`), so
/// it keeps `libs1.so` NEEDED: the program gains a runtime dependency on a
/// library it never uses.
/// Likely: crates/bald-elf-provide-facts/src/positional.rs
/// (`arithmetic_reads` rejects `Expr::Defined`, which is layout-independent).
#[test]
fn gnu_defined_conditional_provide_before_an_as_needed_library_leaves_it_unneeded() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    if !case.reference_gnu() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p2(void);\nint main(void) { puts(\"main\"); p2(); return 0; }\n",
    );
    case.compile(
        "gcc",
        &[],
        "a.c",
        "a.o",
        "#include <stdio.h>\nvoid t3(void) { puts(\"t3@a\"); }\nvoid t4(void) { puts(\"t4@a\"); }\n",
    );
    case.compile("gcc", &["-fPIC"], "s1.c", "s1.o", "#include <stdio.h>\nvoid p2(void) { puts(\"p2@s1\"); }\n");
    ok(
        Command::new("gcc").args(["-shared", "s1.o", "-o", "libs1.so", "-Wl,-soname,libs1.so"]).current_dir(&case.dir),
        "libs1.so",
    );
    case.write("defaults.ld", "PROVIDE(p2 = DEFINED(t3) ? t3 : t4);\n");
    let link = |linker: &str| {
        let args = ["main.o", "a.o", "defaults.ld", "-Wl,--as-needed", "-L.", "-ls1", "-Wl,--no-as-needed"];
        case.link_and_run("gcc", linker, false, &args).map(|run| {
            let exe = case.dir.join(format!("{linker}.out"));
            let dynamic = ok(Command::new("readelf").arg("-dW").arg(exe), "readelf");
            let libs1 = String::from_utf8_lossy(&dynamic.stdout).contains("[libs1.so]");
            format!("{run}libs1.so needed: {libs1}")
        })
    };
    let reference = link("ref");
    assert_eq!(reference.as_deref(), Ok("main\nt3@a\nlibs1.so needed: false"), "GNU ld 2.44");
    assert_eq!(link("bald"), reference, "the PROVIDE defines p2 before the --as-needed libs1.so is opened");
}

/// Severity: runtime. Input: compiler-generated (the round-22 test
/// `gnu_insert_script_provide_before_an_archive_definition_keeps_its_value`
/// linked `-static`: `gcc -static main.o -Wl,-T,ins.ld liba0.a` with
/// `ins.ld` = `SECTIONS { .text.extra : {...} PROVIDE(p0 = t3); } INSERT
/// AFTER .text;` and `liba0.a` holding `a00.o` (defines `p0`) and `a01.o`
/// (defines `t3`); round-23 PROVIDE fuzzer seed 30081 (`-static-pie`),
/// reduced; aarch64 GNU ld 2.44 behaves the same).
///
/// GNU ld folds the `INSERT` script's PROVIDE at its command-line position
/// in every output kind: `p0` is referenced and undefined there, so the
/// script defines it as `t3`, and the later archive's `p0` does not
/// override it. GNU ld 2.44 prints `t3@a01` for `-static`, `-static-pie`,
/// `-pie` and `-no-pie`. bald applies the round-22 rule only when the link
/// has a shared library (gcc's default dynamic links, where libc.so is
/// one): with `-static`/`-static-pie`, or a plain `ld st.o -T ins.ld
/// liba0.a` (even `-pie`/`-shared`), it binds `p0` to `a00.o` and prints
/// `p0@a00`.
/// Likely: crates/bald-elf-provide-facts / crates/bald-elf-prepare
/// (positional INSERT-script PROVIDE facts are only recorded or consulted
/// on a path that a DSO-free link skips).
#[test]
fn gnu_insert_script_provide_keeps_its_value_in_a_static_link() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let case = Case::new();
    if !case.reference_gnu() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p0(void);\nint main(void) { puts(\"main\"); p0(); return 0; }\n",
    );
    case.compile("gcc", &[], "a00.c", "a00.o", "#include <stdio.h>\nvoid p0(void) { puts(\"p0@a00\"); }\n");
    case.compile("gcc", &[], "a01.c", "a01.o", "#include <stdio.h>\nvoid t3(void) { puts(\"t3@a01\"); }\n");
    case.ar("liba0.a", &["a00.o", "a01.o"]);
    case.write(
        "ins.ld",
        "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n  PROVIDE(p0 = t3);\n}\nINSERT AFTER .text;\n",
    );
    let args = ["-static", "main.o", "-Wl,-T,ins.ld", "liba0.a"];
    let reference = case.link_and_run("gcc", "ref", false, &args);
    if reference.as_ref().is_err_and(|error| error.contains("-lc")) {
        eprintln!("skipping: no static libc");
        return;
    }
    assert_eq!(reference.as_deref(), Ok("main\nt3@a01\n"), "GNU ld 2.44");
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("main\nt3@a01\n"),
        "the INSERT script's PROVIDE is folded at its position in a static link too"
    );
}

/// Severity: runtime. Input: compiler-generated (a program calling `p0`,
/// an implicit script with the usual override-or-default idiom
/// `PROVIDE(p0 = DEFINED(p0) ? p0 : t3);`, an object defining `t3`, and a
/// later shared library that also defines `p0`: `gcc main.o b_t3.o
/// defaults.ld libs1.so`; round-23 PROVIDE fuzzer seed 40090 (aarch64,
/// illegal instruction), reduced; x86-64 and aarch64 GNU ld 2.44 agree; the
/// data form `PROVIDE(cfg = DEFINED(cfg) ? cfg : dflt);` reads the ELF
/// header instead of `dflt`).
///
/// GNU ld folds the PROVIDE at its script position, where `p0` is
/// referenced and still undefined, so `DEFINED(p0)` is false and the
/// script defines `p0` as `t3`; the later library's `p0` does not override
/// it. GNU ld 2.44 prints `main` and `t3@b_t3` (with `--as-needed` or
/// `--no-as-needed`). bald defines `p0` as the absolute value 0 (`nm`: `0
/// A p0`, also exported in `.dynsym`): `main` calls address 0 and the
/// program crashes. Without the shared library, or in ld.lld mode, bald
/// binds `t3` like the reference.
/// Likely: crates/bald-elf-provide-facts / crates/bald-script-early (the
/// positional activation of a self-referential `DEFINED()` PROVIDE whose
/// name a later DSO defines: the final value reads its own placeholder).
#[test]
fn gnu_self_defined_provide_before_a_defining_library_takes_its_default() {
    if !have(&["gcc"]) {
        return;
    }
    let case = Case::new();
    if !case.reference_gnu() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    case.compile(
        "gcc",
        &[],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p0(void);\nint main(void) { puts(\"main\"); p0(); return 0; }\n",
    );
    case.compile("gcc", &[], "b_t3.c", "b_t3.o", "#include <stdio.h>\nvoid t3(void) { puts(\"t3@b_t3\"); }\n");
    case.compile("gcc", &["-fPIC"], "s1.c", "s1.o", "#include <stdio.h>\nvoid p0(void) { puts(\"p0@s1\"); }\n");
    ok(
        Command::new("gcc").args(["-shared", "s1.o", "-o", "libs1.so", "-Wl,-soname,libs1.so"]).current_dir(&case.dir),
        "libs1.so",
    );
    case.write("defaults.ld", "PROVIDE(p0 = DEFINED(p0) ? p0 : t3);\n");
    let args = ["main.o", "b_t3.o", "defaults.ld", "-Wl,--no-as-needed", "libs1.so"];
    assert_eq!(case.link_and_run("gcc", "ref", false, &args).as_deref(), Ok("main\nt3@b_t3\n"), "GNU ld 2.44");
    assert_eq!(
        case.link_and_run("gcc", "bald", false, &args).as_deref(),
        Ok("main\nt3@b_t3\n"),
        "DEFINED(p0) is false where the PROVIDE is folded, so p0 is t3"
    );
}
