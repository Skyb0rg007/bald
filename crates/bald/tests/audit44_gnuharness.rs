#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-44 GNU-personality findings of the persistent differential
//! resolution harness (scratchpad `harness/gnu`: exhaustive small link lines
//! of native / GCC `-flto` / clang `-flto` (full and ThinLTO) objects,
//! archive members, shared libraries, linker-script atoms, `--defsym`,
//! `--wrap`, version scripts and archive variants, compared against GNU ld
//! 2.44 on run output, DT_NEEDED, .dynsym, the `-Map` extraction table and
//! the LTO plugin resolution). Each test is the minimal config of one
//! bucket, written out as C.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::compiler_archiver;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

const DRIVER: &str = "#include <dlfcn.h>\n#include <stdio.h>\n\
    int main(int argc, char **argv) {\n\
      void *h = dlopen(argv[1], RTLD_NOW);\n\
      if (!h) { printf(\"dlopen failed: %s\\n\", dlerror()); return 0; }\n\
      void (*e)(void) = (void (*)(void))dlsym(h, \"entry\");\n\
      if (e) e(); else puts(\"no entry\");\n\
      return 0;\n\
    }\n";

impl Case {
    /// A scratch directory with `bald/ld` and `gnu/ld` driver directories;
    /// `None` (test skipped) when gcc or ar is missing.
    fn new() -> Option<Self> {
        if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
            eprintln!("skipping: gcc or ar unavailable");
            return None;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("gnu", PathBuf::from(GNU_LD))] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Some(Self { _tmp: tmp, dir })
    }

    /// Whether `driver -flto` objects can be built and linked here (for
    /// clang: the LLVM gold plugin is installed).
    fn lto(&self, driver: &str) -> bool {
        self.write("probe.c", "int probe(void) { return 0; }\n");
        let built = Command::new(driver)
            .args(["-flto", "-c", "probe.c", "-o", "probe_ir.o"])
            .current_dir(&self.dir)
            .output()
            .is_ok_and(|out| out.status.success());
        let plugin = driver != "clang"
            || Command::new("clang")
                .arg("-print-file-name=LLVMgold.so")
                .output()
                .is_ok_and(|out| Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_file());
        built && plugin
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Compiles `<name>.c` with `driver` (`-flto` when `ir`) into
    /// `<name>_<driver>.o` and returns that name.
    fn object(&self, driver: &str, name: &str, ir: bool, pic: &str) -> String {
        let out = format!("{name}_{driver}{}.o", if ir { "_ir" } else { "" });
        let mut args = vec!["-O1", pic, "-c"];
        if ir {
            args.push("-flto");
        }
        let src = format!("{name}.c");
        args.extend([src.as_str(), "-o", out.as_str()]);
        self.run(driver, &args);
        out
    }

    /// `lib<name>.so` (soname `lib<name>.so`) from `<name>.c`.
    fn shared(&self, name: &str) -> String {
        let lib = format!("lib{name}.so");
        self.run("gcc", &["-O1", "-fPIC", "-shared", &format!("-Wl,-soname,{lib}"), &format!("{name}.c"), "-o", &lib]);
        lib
    }

    /// `<driver> -B<linker>/ -O1 <args> -o <out>`; on success the program's
    /// output (with `-shared` in `args`: the output of a `dlopen` driver
    /// calling the library's `entry`) followed by `needed: <DT_NEEDED other
    /// than libc>`, or `link failed: <diagnostics>`.
    fn link_and_run(&self, linker: &str, driver: &str, out: &str, args: &[&str]) -> String {
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        let link = command
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-O1")
            .args(args)
            .arg("-o")
            .arg(out)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let run = if args.contains(&"-shared") {
            if !self.dir.join("drv").exists() {
                self.write("drv.c", DRIVER);
                self.run("gcc", &["-O1", "drv.c", "-o", "drv", "-ldl"]);
            }
            Command::new(self.dir.join("drv"))
                .arg(self.dir.join(out))
                .current_dir(&self.dir)
                .env("LD_LIBRARY_PATH", &self.dir)
                .output()
                .unwrap()
        } else {
            Command::new(self.dir.join(out)).current_dir(&self.dir).env("LD_LIBRARY_PATH", &self.dir).output().unwrap()
        };
        let mut text = String::from_utf8_lossy(&run.stdout).into_owned();
        if !run.status.success() {
            text.push_str(&format!("exit: {}\n", run.status));
        }
        text.push_str(&format!("needed: {}\n", needed(&self.dir.join(out)).join(" ")));
        text
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it
    /// still gives `expected`. Returns a failure line, or an empty string.
    fn check(&self, driver: &str, out: &str, args: &[&str], expected: &str, why: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run("gnu", driver, &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        let bald = self.link_and_run("bald", driver, &format!("{out}.bald"), args);
        if bald != expected {
            return format!("{out}: {why}: expected {expected:?}, bald gave {bald:?}");
        }
        String::new()
    }
}

/// The `DT_NEEDED` entries of `path`, without `libc.so.6`, from `readelf -d`.
fn needed(path: &Path) -> Vec<String> {
    let Ok(out) = Command::new("readelf").arg("-d").arg(path).output() else {
        return vec!["<readelf missing>".to_owned()];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).and_then(|rest| rest.split(']').next()))
        .filter(|name| *name != "libc.so.6")
        .map(str::to_owned)
        .collect()
}

fn assert_clean(failures: &[String]) {
    let failures: Vec<_> = failures.iter().filter(|f| !f.is_empty()).collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

const MAIN_READS_S: &str = "#include <stdio.h>\nextern long s[];\n\
    int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n";

/// A shared library whose constructor prints the `s` it sees.
fn library_source(tag: &str, definition: &str) -> String {
    format!(
        "#include <stdio.h>\n{definition}\n\
         __attribute__((constructor)) static void c(void) {{ printf(\"ctor {tag} s=%ld\\n\", s[0]); }}\n"
    )
}

/// Severity: runtime (the program and every object read a different
/// variable than under GNU ld: the IR weak definition's 32 instead of the
/// library's 12). Input: compiler-generated (legacy `-fcommon` C under
/// `-flto`: a shared library placed early under Ubuntu's default
/// `--as-needed` with a weak definition, then an IR tentative definition and
/// an IR weak definition of the same variable; harness bucket `[gcc-lto
/// pie] VIEW l.C1 bald=s:l.W gnu=s:n.W & ... WINNER s bald=l.W gnu=n.W`,
/// minimal config `gcc/pie/-/o.U/n.W l.C1 l.W`, also with an IR main and
/// with clang 18 LLVMgold; the round-43 test
/// `gnu_lto_shared_output_ir_common_is_not_displaced_by_an_earlier_weak_library_definition`
/// is the `-shared` sibling, where GNU keeps the COMMON instead).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o -Wl,--as-needed libw.so c_ir.o
/// w_ir.o` (`libw.so`: weak `s` = 12; `c_ir.o`: COMMON `s`, `get`;
/// `w_ir.o`: weak `s` = 32, `getwk`): the plugin keeps the COMMON
/// (`c_ir.o` PREVAILING_DEF_IRONLY_EXP, `w_ir.o` PREEMPTED_IR), and the
/// reloaded weak library definition then supplies `s` (copy relocation):
/// every reader sees 12, `libw.so` needed.
///
/// bald lets the IR weak definition prevail (`w_ir.o`
/// PREVAILING_DEF_IRONLY_EXP, the COMMON PREEMPTED_IR): every reader sees 32.
///
/// Likely: crates/bald-link-lto-plugin resolution of an IR COMMON beside an
/// IR weak definition / crates/bald-resolve-dso-commons (reloaded weak
/// shared definition against the surviving COMMON).
#[test]
fn gnu_lto_ir_common_before_an_ir_weak_definition_yields_to_an_earlier_weak_library_definition() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\nlong getwk(void);\n\
         int main(void) { printf(\"s=%ld get=%ld getwk=%ld\\n\", s[0], get(), getwk()); return 0; }\n",
    );
    case.write("w.c", &library_source("w", "__attribute__((weak)) long s[1] = {12};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("iw.c", "__attribute__((weak)) long s[1] = {32};\nlong getwk(void) { return s[0]; }\n");
    let libw = case.shared("w");
    let m = case.object("gcc", "m", false, "-fPIE");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let c = case.object(driver, "c", true, "-fPIE");
        let iw = case.object(driver, "iw", true, "-fPIE");
        failures.push(case.check(
            driver,
            &format!("weaklib_{driver}"),
            &["-flto", "-pie", &m, "-Wl,--as-needed", &libw, &c, &iw],
            "ctor w s=12\ns=12 get=12 getwk=12\nneeded: libw.so\n",
            "the reloaded weak library definition supplies s, not the IR weak definition",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the variable is initialized with a weak object's 32
/// where GNU ld's program reads 0). Input: compiler-generated (an `-flto`
/// program, a shared library with a weak definition under Ubuntu's default
/// `--as-needed`, then an IR `-fcommon` tentative definition and an
/// ordinary object's weak definition of the same variable; harness bucket
/// `[gcc-lto pie] VIEW l.C1 bald=s:o.W gnu=s:zero & ... WINNER s bald=o.W
/// gnu=zero`, minimal config `gcc/pie/-/l.U/n.W l.C1 o.W`, also clang 18
/// LLVMgold; without the library, with a native COMMON or a native main
/// bald matches).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m_ir.o -Wl,--as-needed libw.so
/// c_ir.o w.o` (`libw.so`: weak `s` = 12; `c_ir.o`: COMMON `s`, `get`;
/// native `w.o`: weak `s` = 32, `getwk`): a COMMON beats a weak definition,
/// so the plugin's COMMON (PREVAILING_DEF) is the program's `s`; the
/// library is loaded but binds to the program's copy: every reader sees 0.
///
/// bald tells GCC PREEMPTED_REG for the COMMON and binds `s` to `w.o`'s
/// weak definition (exported WEAK): every reader, the library included,
/// sees 32.
///
/// Likely: crates/bald-link-lto-plugin resolution / crates/bald-lto-rescan
/// reload (a native weak definition read after the reloaded weak library
/// definition replaces the IR COMMON).
#[test]
fn gnu_lto_ir_common_beats_a_later_native_weak_definition_beside_a_weak_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\nlong getwk(void);\n\
         int main(void) { printf(\"s=%ld get=%ld getwk=%ld\\n\", s[0], get(), getwk()); return 0; }\n",
    );
    case.write("w.c", &library_source("w", "__attribute__((weak)) long s[1] = {12};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("ow.c", "__attribute__((weak)) long s[1] = {32};\nlong getwk(void) { return s[0]; }\n");
    let libw = case.shared("w");
    let ow = case.object("gcc", "ow", false, "-fPIE");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let m = case.object(driver, "m", true, "-fPIE");
        let c = case.object(driver, "c", true, "-fPIE");
        failures.push(case.check(
            driver,
            &format!("commonweak_{driver}"),
            &["-flto", "-pie", &m, "-Wl,--as-needed", &libw, &c, &ow],
            "ctor w s=0\ns=0 get=0 getwk=0\nneeded: libw.so\n",
            "the IR COMMON, not the native weak definition, is the program's s",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a static-library member GNU ld never loads is linked:
/// its constructor runs). Input: compiler-generated (legacy `-fcommon` C
/// under `-flto`: an IR tentative definition, an IR static library whose
/// member has a weak definition, a shared library defining the variable
/// under Ubuntu's default `--as-needed`, then a second IR static library
/// whose member defines it - the usual `-lfoo -lbar` layout; harness bucket
/// `[gcc-lto pie] CTOR bald+ b.D & LOADED bald+ b.D`, minimal config
/// `gcc/pie/-/o.U/l.C1 b.W n.D b.D`, also clang 18 LLVMgold; without the
/// weak member bald matches, which separates it from the round-43
/// `gnu_lto_common_displaced_by_an_as_needed_library_probes_no_later_ir_member`).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o c_ir.o libW.a -Wl,--as-needed
/// libd.so libD.a` (`c_ir.o`: COMMON `s`; `libW.a` = [`w_ir.o`: weak `s`];
/// `libd.so`: `s` = 11; `libD.a` = [`d_ir.o`: `s` = 41, constructor `ctor
/// b`]): `libd.so` defines `s` when `libD.a` is read, so nothing extracts
/// `d_ir.o`: `ctor d s=11`, `s=11`.
///
/// bald still treats `s` as wanting a definition and loads `d_ir.o` (its
/// constructor runs; the plugin is told RESOLVED_DYN for its `s`).
///
/// Likely: crates/bald-resolve-extract-shadows (COMMON probe after a weak IR
/// member and a displacing `--as-needed` definition).
#[test]
fn gnu_lto_common_beside_an_ir_weak_member_displaced_by_a_library_extracts_no_later_definition() {
    let Some(case) = Case::new() else { return };
    case.write("d.c", &library_source("d", "long s[1] = {11};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("iw.c", "__attribute__((weak)) long s[1] = {32};\nlong getwk(void) { return s[0]; }\n");
    case.write(
        "id.c",
        "#include <stdio.h>\nlong s[1] = {41};\nlong getd(void) { return s[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor b\"); }\n",
    );
    case.write("m.c", MAIN_READS_S);
    let libd = case.shared("d");
    let m = case.object("gcc", "m", false, "-fPIE");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let c = case.object(driver, "c", true, "-fPIE");
        let (libw, libdd) = (format!("libW_{driver}.a"), format!("libD_{driver}.a"));
        let iw = case.object(driver, "iw", true, "-fPIE");
        let id = case.object(driver, "id", true, "-fPIE");
        case.run(&compiler_archiver(driver), &["rcs", &libw, &iw]);
        case.run(&compiler_archiver(driver), &["rcs", &libdd, &id]);
        failures.push(case.check(
            driver,
            &format!("later_{driver}"),
            &["-flto", "-pie", &m, &c, &libw, "-Wl,--as-needed", &libd, &libdd],
            "ctor d s=11\ns=11\nneeded: libd.so\n",
            "libD.a's member is not extracted: libd.so already defines s",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a library GNU ld records in DT_NEEDED is dropped: it is
/// not loaded and its constructor never runs). Input: compiler-generated
/// (an `-flto` program reading a variable, two shared libraries under
/// Ubuntu's default `--as-needed` - the first with a weak, the second with a
/// strong definition - then an IR `-fcommon` tentative definition; harness
/// bucket `[gcc-lto pie] CTOR bald- n.D & NEEDED bald- n.D & DYNSYM s ...`,
/// minimal config `gcc/pie/-/l.U/n.W n.D l.C1`, also `-shared` and clang 18
/// LLVMgold; without the weak library, or with a native COMMON, bald
/// matches. Not audit42_gnures'
/// `gnu_lto_reload_needs_an_as_needed_library_defining_a_name_later_native_objects_define_and_use`,
/// where the later objects are native and nothing references the name on
/// the first read).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m_ir.o -Wl,--as-needed libw.so
/// libd.so c_ir.o`: GNU ld's post-plugin reload revisits both libraries
/// while the IR COMMON is pending, and `libd.so`'s strong definition is
/// recorded as a use: both libraries are needed (`s` stays bound to
/// `libw.so`'s 12): `ctor d s=12`, `ctor w s=12`, `s=12`.
///
/// bald leaves `libd.so` out (`ctor w s=12`, `s=12`, only `libw.so`).
///
/// Likely: crates/bald-lto-rescan/src/reload.rs (`--as-needed` demand of a
/// strong shared definition after a weak one for an IR COMMON).
#[test]
fn gnu_lto_reload_needs_a_strong_library_after_a_weak_one_for_a_later_ir_common() {
    let Some(case) = Case::new() else { return };
    case.write("m.c", MAIN_READS_S);
    case.write("w.c", &library_source("w", "__attribute__((weak)) long s[1] = {12};"));
    case.write("d.c", &library_source("d", "long s[1] = {11};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    let (libw, libd) = (case.shared("w"), case.shared("d"));
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let m = case.object(driver, "m", true, "-fPIE");
        let c = case.object(driver, "c", true, "-fPIE");
        failures.push(case.check(
            driver,
            &format!("twolibs_{driver}"),
            &["-flto", "-pie", &m, "-Wl,--as-needed", &libw, &libd, &c],
            "ctor d s=12\nctor w s=12\ns=12\nneeded: libw.so libd.so\n",
            "the reload needs the strong library after the weak one",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a library GNU ld records in DT_NEEDED is dropped: it is
/// not loaded and its constructor never runs). Input: compiler-generated
/// plus a realistic implicit linker script (`PROVIDE(s = s_fb);` given as an
/// input file, as projects supply default values for optional hooks; an
/// `-flto -shared` library weakly referencing `s`, a shared library defining
/// it under Ubuntu's default `--as-needed`, then an IR `-fcommon` tentative
/// definition; harness bucket `[gcc-lto shared +P] CTOR bald- n.D & NEEDED
/// bald- n.D`, minimal config `gcc/shared/P/l.WU n.D l.C1`, also clang 18
/// LLVMgold; without the script bald matches).
///
/// Rule (GNU ld 2.44): `gcc -flto -shared e_ir.o -Wl,--as-needed libd.so
/// c_ir.o prov.ld`: the PROVIDE keeps `s` referenced when GNU ld reloads the
/// libraries after the plugin, so `libd.so` is needed (the PROVIDE still
/// defines `s`: everything reads 7777): `ctor d s=7777`, `s=7777 get=7777`,
/// `libd.so` needed.
///
/// bald leaves `libd.so` out (same values, no `ctor d`).
///
/// Likely: crates/bald-lto-rescan/src/reload.rs (script PROVIDE references
/// are not `--as-needed` demand at the reload).
#[test]
fn gnu_lto_reload_needs_an_as_needed_library_for_a_provided_name_an_ir_common_declares() {
    let Some(case) = Case::new() else { return };
    case.write(
        "e.c",
        "#include <stdio.h>\nextern long s[] __attribute__((weak));\nlong s_fb[1] = {7777};\n\
         long get(void);\n\
         void entry(void) { printf(\"s=%ld get=%ld\\n\", s ? s[0] : -1, get()); }\n",
    );
    case.write("d.c", &library_source("d", "long s[1] = {11};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("prov.ld", "PROVIDE(s = s_fb);\n");
    let libd = case.shared("d");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let e = case.object(driver, "e", true, "-fPIC");
        let c = case.object(driver, "c", true, "-fPIC");
        failures.push(case.check(
            driver,
            &format!("libprov_{driver}.so"),
            &["-flto", "-shared", &e, "-Wl,--as-needed", &libd, &c, "prov.ld"],
            "ctor d s=7777\ns=7777 get=7777\nneeded: libd.so\n",
            "the PROVIDE keeps s referenced at the reload, so libd.so is needed",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (an archive member GNU ld loads is left out - its
/// constructor never runs - and an `--as-needed` library GNU ld records in
/// DT_NEEDED is dropped). Input: compiler-generated plus a realistic
/// command-line option (`-Wl,--defsym,s=s_fb`, as projects use to alias an
/// optional hook to a default, in a program with a legacy `-fcommon`
/// tentative definition of the same name and a static or shared library
/// defining it; harness buckets `[native pie +D] CTOR bald- a.D & LOADED
/// bald- a.D` (minimal `nat/pie/D/o.U/o.C1 a.D`) and `[native pie +D] CTOR
/// bald- n.D & NEEDED bald- n.D` (`nat/pie/D/o.U/o.C1 n.D`), the same for
/// `-shared`, and with GCC / clang IR COMMONs or members, ~40 configs).
///
/// Rule (GNU ld 2.44): `--defsym` is an assignment evaluated after the
/// inputs are loaded, so while archives and libraries are read `s` is still
/// the COMMON of `c.o`: `gcc -pie -Wl,--defsym,s=s_fb m.o c.o libA.a`
/// extracts `a.o` (`s` = 41, constructor `ctor a`) for the COMMON (map:
/// `libA.a(a.o)  c.o (s)`), and with `-Wl,--as-needed libd.so` instead the
/// library's definition makes it needed; the assignment then wins: `s=7777`
/// everywhere.
///
/// bald treats a `--defsym` given before the inputs as defined from the
/// start: `a.o` is not loaded and `libd.so` is not needed (values agree;
/// with the option after the inputs bald loads `a.o` but still drops
/// `libd.so`).
///
/// Likely: crates/bald-resolve-extract (command-line `--defsym` symbols are
/// not definitions while archives and `--as-needed` libraries are scanned).
#[test]
fn gnu_defsym_does_not_hide_a_common_from_archive_and_as_needed_library_loading() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong s_fb[1] = {7777};\n\
         int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write(
        "a.c",
        "#include <stdio.h>\nlong s[1] = {41};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a\"); }\n",
    );
    case.write("d.c", &library_source("d", "long s[1] = {11};"));
    let m = case.object("gcc", "m", false, "-fPIE");
    let c = case.object("gcc", "c", false, "-fPIE");
    let a = case.object("gcc", "a", false, "-fPIE");
    case.run("ar", &["rcs", "libA.a", &a]);
    let libd = case.shared("d");
    let failures = [
        case.check(
            "gcc",
            "defsym_archive",
            &["-pie", "-Wl,--defsym,s=s_fb", &m, &c, "libA.a"],
            "ctor a\ns=7777\nneeded: \n",
            "the COMMON still extracts the archive definition",
        ),
        case.check(
            "gcc",
            "defsym_library",
            &["-pie", "-Wl,--defsym,s=s_fb", &m, &c, "-Wl,--as-needed", &libd],
            "ctor d s=7777\ns=7777\nneeded: libd.so\n",
            "the COMMON still makes the --as-needed library defining s needed",
        ),
    ];
    assert_clean(&failures);
}

/// Severity: wrong-output (an extra DT_NEEDED: the loader maps a library
/// nothing uses and runs its constructor, and the program exports `s`).
/// Input: compiler-generated plus a realistic command-line option (an
/// `-flto` program whose reference is satisfied by `-Wl,--defsym,s=s_fb`,
/// linked with Ubuntu's default `--as-needed` against a library that also
/// defines `s`; harness bucket `[gcc-lto pie +D] CTOR bald+ n.D & NEEDED
/// bald+ n.D & DYNSYM s ...`, minimal config `gcc/pie/D/l.U/n.D`, 16
/// configs, also `-shared` and clang 18 LLVMgold; with a native object bald
/// matches GNU ld).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie -Wl,--defsym,s=s_fb m_ir.o
/// -Wl,--as-needed libd.so`: the `--defsym` (given before the inputs)
/// defines `s`, so `libd.so` is not needed: `s=7777`, no DT_NEEDED, `s` not
/// exported. (With the option after the library GNU ld needs it too.)
///
/// bald records `libd.so` (its constructor runs) and exports `s`: the
/// post-plugin `--as-needed` demand counts the IR reference although the
/// assignment defines the name.
///
/// Likely: crates/bald-lto-rescan/src/reload.rs / crates/bald-link-lto-plugin
/// (`--defsym` names in the reload's `--as-needed` demand).
#[test]
fn gnu_lto_defsym_defined_ir_reference_does_not_need_an_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong s_fb[1] = {7777};\n\
         int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write("d.c", &library_source("d", "long s[1] = {11};"));
    let libd = case.shared("d");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let m = case.object(driver, "m", true, "-fPIE");
        failures.push(case.check(
            driver,
            &format!("defsym_{driver}"),
            &["-flto", "-pie", "-Wl,--defsym,s=s_fb", &m, "-Wl,--as-needed", &libd],
            "s=7777\nneeded: \n",
            "the --defsym defines s; libd.so is not needed",
        ));
    }
    assert_clean(&failures);
}

/// Severity: rejection (bald refuses the link: `the assignment to s_q:
/// linker script: undefined symbol s in a script expression`). Input:
/// compiler-generated plus a realistic implicit linker script
/// (`s_q = DEFINED(s) ? s : s_fb;`, the usual "use the hook if present"
/// idiom, in a `-shared` link whose `s` is a legacy `-fcommon` tentative
/// definition in an `-flto` object beside a library defining it weakly;
/// harness bucket `[gcc-lto shared +Q] REJECT bald OTHER`, minimal config
/// `gcc/shared/Q/o.U/s.W l.C1`, 4 configs, also clang 18 LLVMgold).
///
/// Rule (GNU ld 2.44): `gcc -flto -shared e.o libw.so c_ir.o q.ld`: `s` is
/// defined (the IR COMMON, allocated in the output), so `DEFINED(s)` is
/// true and `s_q` is `s`: the library loads and prints `s=0 q=0`.
///
/// bald fails the link: the conditional's `s` is treated as undefined once
/// the plugin's object replaces the IR COMMON.
///
/// Likely: crates/bald-script-eval / crates/bald-link-lto-plugin (script
/// symbol values of names defined by an IR COMMON).
#[test]
fn gnu_lto_script_conditional_reads_a_name_an_ir_common_defines() {
    let Some(case) = Case::new() else { return };
    case.write(
        "e.c",
        "#include <stdio.h>\nextern long s[];\nextern long s_q[];\nlong s_fb[1] = {7777};\n\
         void entry(void) { printf(\"s=%ld q=%ld\\n\", s[0], s_q[0]); }\n",
    );
    case.write("w.c", &library_source("w", "__attribute__((weak)) long s[1] = {12};"));
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("q.ld", "s_q = DEFINED(s) ? s : s_fb;\n");
    let libw = case.shared("w");
    let e = case.object("gcc", "e", false, "-fPIC");
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let c = case.object(driver, "c", true, "-fPIC");
        failures.push(case.check(
            driver,
            &format!("libq_{driver}.so"),
            &["-flto", "-shared", &e, &libw, &c, "q.ld"],
            "ctor w s=0\ns=0 q=0\nneeded: libw.so\n",
            "DEFINED(s) is true and s is the IR COMMON",
        ));
    }
    assert_clean(&failures);
}

/// Severity: rejection (bald stops with `undefined symbol: __wrap_t`).
/// Input: compiler-generated (clang 18 `-flto` code that calls an optional
/// hook through a weak declaration - `if (t) t()` - linked with
/// `-Wl,--wrap=t`, as unit-test mocking (cmocka-style) does, with the
/// wrapper `__wrap_t` in a static library; `-fuse-ld=bfd`, LLVMgold;
/// harness bucket `[llvm-lto pie +W] REJECT bald UNDEF:__wrap_t`, 27
/// configs, minimal `clang/pie/W/l.Z/b.Z.w l.Z.d`; with a strong call
/// bald links and wraps).
///
/// Rule: GNU ld 2.44 links `clang -flto -pie -Wl,--wrap=t m_ir.o libw.a
/// t_ir.o` (it does not redirect IR-internal calls: `t=7`). bald documents
/// (docs/compatibility.md, LLVMgold `--wrap`) that it follows lld here, and
/// LLD 23 links the same objects too, extracting `libw.a`'s wrapper:
/// `t=107`; bald's own ld.lld personality does the same.
///
/// bald's GNU personality does not extract the archive's `__wrap_t` for the
/// weak wrapped reference, yet the LTO output calls `__wrap_t`, so the link
/// fails.
///
/// Likely: crates/bald-link-lto-plugin (`get_wrap_symbols` / archive demand
/// of `__wrap_` names for weak IR references in the GNU personality).
#[test]
fn gnu_clang_lto_weak_wrapped_reference_extracts_the_archive_wrapper() {
    let Some(case) = Case::new() else { return };
    if !case.lto("clang") {
        eprintln!("skipping: no clang -flto / LLVMgold");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long t(void) __attribute__((weak));\n\
         int main(void) { printf(\"t=%ld\\n\", t ? t() : -1L); return 0; }\n",
    );
    case.write("t.c", "long t(void) { return 7; }\n");
    case.write(
        "w.c",
        "extern long __real_t(void) __attribute__((weak));\n\
         long __wrap_t(void) { return (__real_t ? __real_t() : 0) + 100; }\n",
    );
    let m = case.object("clang", "m", true, "-fPIE");
    let t = case.object("clang", "t", true, "-fPIE");
    let w = case.object("clang", "w", true, "-fPIE");
    case.run(&compiler_archiver("clang"), &["rcs", "libw.a", &w]);
    let args = ["-flto", "-pie", "-Wl,--wrap=t", &m, "libw.a", &t];
    if Path::new(GNU_LD).is_file() {
        let reference = case.link_and_run("gnu", "clang", "wrap.gnu", &args);
        assert_eq!(reference, "t=7\nneeded: \n", "GNU ld 2.44 reference changed");
    }
    let bald = case.link_and_run("bald", "clang", "wrap.bald", &args);
    assert_eq!(bald, "t=107\nneeded: \n", "the archive's __wrap_t must be extracted (lld's model)");
}
