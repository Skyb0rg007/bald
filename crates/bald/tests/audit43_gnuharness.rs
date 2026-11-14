#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-43 GNU-personality findings of the persistent differential
//! resolution harness (scratchpad `harness/gnu`: exhaustive small link lines
//! of native / GCC `-flto` / clang `-flto` objects, archive members and
//! shared libraries, compared against GNU ld 2.44 on run output, DT_NEEDED,
//! .dynsym, the `-Map` extraction table and the LTO plugin resolution).
//! Each test is the minimal config of one new bucket, written out as C.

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

    /// `<driver> -B<linker>/ -O1 <args>`, then runs the program: its output
    /// followed by `needed: <DT_NEEDED other than libc>`, or `link failed:
    /// <diagnostics>`.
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
        let run =
            Command::new(self.dir.join(out)).current_dir(&self.dir).env("LD_LIBRARY_PATH", &self.dir).output().unwrap();
        let mut text = String::from_utf8_lossy(&run.stdout).into_owned();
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

/// Severity: wrong-output (an extra `DT_NEEDED`: the loader maps a library
/// nothing uses and runs its constructor, packaging tools record the
/// dependency, and the program exports `s@@V1`). Input: compiler-generated
/// (an `-flto` object whose variable is defined through GCC's
/// `__attribute__((symver("s@@V1")))` - clang: `.symver s_v1, s@@V1` - as
/// versioned libraries' static/compat builds do, linked with Ubuntu's
/// default `--as-needed` against a shared library that also defines `s`;
/// harness bucket `[gcc-lto pie] CTOR bald+ n.D & NEEDED bald+ n.D & DYNSYM
/// s ...@@V1`, minimal config `gcc/pie/-/o.U/l.VD n.D`, 5 configs per
/// compiler, and the same with the library weak, COMMON or versioned).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o v_ir.o -Wl,--as-needed libd.so`
/// with `m.o` reading `s`, `v_ir.o` defining `s@@V1` (value 106) and
/// `libd.so` defining `s` (211, its constructor prints `ctor d`): the IR's
/// default-version definition answers `m.o`'s reference, so `libd.so` is
/// not needed: output `s=106`, DT_NEEDED libc only (GCC 13 and clang 18
/// LLVMgold). bald does the same when `v.o` is native.
///
/// With the IR definition bald records `libd.so` (its constructor runs) and
/// exports `s@@V1`: the plugin-time `--as-needed` demand does not count a
/// `.symver` default-version definition from an IR symbol table as defining
/// `s` (the round-39 repair covered native `.symver` definitions beside IR).
///
/// Likely: crates/bald-link-lto-plugin runtime.rs (`--as-needed` demand of
/// claimed IR symbols) with crates/bald-resolve-symver (IR `@@` names).
#[test]
fn gnu_lto_ir_symver_default_definition_does_not_need_a_later_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write("m.c", MAIN_READS_S);
    case.write(
        "d.c",
        "#include <stdio.h>\nlong s[1] = {211};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor d\"); }\n",
    );
    case.write("v_gcc.c", "__attribute__((symver(\"s@@V1\"))) long s_v1[1] = {106};\n");
    case.write("v_clang.c", "long s_v1[1] = {106};\n__asm__(\".symver s_v1, s@@V1\");\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("v_{driver}_ir.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", &format!("v_{driver}.c"), "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("symver_{driver}"),
            &["-flto", "-pie", "m.o", &ir, "-Wl,--as-needed", "libd.so"],
            "s=106\nneeded: \n",
            "the IR s@@V1 definition answers the reference; libd.so is not needed",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (one variable becomes two: code in the object with
/// the tentative definition reads its own zeroed copy, the rest of the
/// program the initialized one). Input: compiler-generated (a `-fcommon`
/// tentative definition compiled with `-fvisibility=hidden` - here
/// `__attribute__((visibility("hidden")))` - and a definition of the same
/// variable through `__attribute__((symver("s@@V1")))`, both `gcc -flto`;
/// harness bucket `[gcc-lto pie] VIEW l.HC bald=s:zero gnu=s:l.VD`, minimal
/// config `gcc/pie/-/o.U/l.HC l.VD`, also with either side an archive
/// member; the decision-only bucket `LTO-RES s in l.C1: bald=PREEMPTED_IR
/// gnu=RESOLVED_IR` (88 configs) is the same resolution with a default
/// visibility COMMON, which GCC happens to merge anyway).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o hc_ir.o v_ir.o`: the COMMON
/// `s` in `hc_ir.o` is overridden by `v_ir.o`'s `s@@V1`, so GNU ld tells
/// liblto_plugin RESOLVED_IR for it (a reference to the IR definition) and
/// GCC binds `hc_ir.o`'s accesses to `s_v1`: `get()` returns 206.
///
/// bald reports the COMMON as PREEMPTED_IR; GCC then keeps the hidden
/// COMMON as a separate local variable, and `get()` returns 0.
///
/// Likely: crates/bald-link-lto-plugin resolution (GCC LDPR for a COMMON
/// overridden by an IR definition: RESOLVED_IR, not PREEMPTED_IR).
#[test]
fn gnu_gcc_lto_hidden_ir_common_resolves_to_an_ir_symver_default_definition() {
    let Some(case) = Case::new() else { return };
    if !case.lto("gcc") {
        eprintln!("skipping: no gcc -flto support");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\n\
         int main(void) { printf(\"s=%ld get=%ld\\n\", s[0], get()); return 0; }\n",
    );
    case.write("hc.c", "__attribute__((common, visibility(\"hidden\"))) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("v.c", "__attribute__((symver(\"s@@V1\"))) long s_v1[1] = {206};\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-flto", "-fPIE", "-c", "hc.c", "-o", "hc_ir.o"]);
    case.run("gcc", &["-O1", "-flto", "-fPIE", "-c", "v.c", "-o", "v_ir.o"]);
    let failure = case.check(
        "gcc",
        "hidden_common",
        &["-flto", "-pie", "m.o", "hc_ir.o", "v_ir.o"],
        "s=206 get=206\nneeded: \n",
        "the hidden COMMON is resolved to the IR s@@V1 definition",
    );
    assert_clean(&[failure]);
}

/// Severity: runtime (static constructors run in a different order).
/// Input: compiler-generated (an `-flto` static library whose member that
/// holds a `-fcommon` tentative definition the program reads also calls a
/// function of an earlier member of the same archive - ordinary C library
/// layout; harness bucket `[gcc-lto pie] CTOR-ORDER` (also `[llvm-lto pie]`),
/// minimal config `gcc/pie/-/o.U/b.Z.d b.C1.r`, with the decision-level
/// `CLAIM-ORDER bald=b.Z.d,b.C1.r gnu=b.C1.r,b.Z.d`; the same order
/// difference shows with native members `a.Z.d a.D.r` upgrading an IR
/// COMMON, `gcc/pie/-/o.U/l.C1 a.Z.d a.D.r`).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o libA.a`, `libA.a` = [`t_ir.o`
/// defining `t` (constructor `ctor t`), `c_ir.o` with COMMON `s`, calling
/// `t` (constructor `ctor c`)]. `m.o`'s reference to `s` extracts `c_ir.o`
/// first, its reference to `t` then extracts `t_ir.o`; GNU ld claims the
/// members in that order (`.res`: `libA.a@<c_ir>` before `libA.a@<t_ir>`;
/// LLVMgold's resolution file likewise), and the plugin's output follows
/// it: GCC 13 prints `ctor t`, `ctor c`, clang 18 LLVMgold `ctor c`,
/// `ctor t`. With a strong definition instead of the COMMON bald matches.
///
/// bald claims `t_ir.o` before `c_ir.o` (archive order), and both
/// compilers' constructors run in the opposite order.
///
/// Likely: crates/bald-resolve-extract (a member extracted because its
/// COMMON satisfies an undefined reference is recorded after the members
/// it pulls in) / crates/bald-link-lto-plugin claim order.
#[test]
fn gnu_lto_member_whose_common_answers_a_reference_is_claimed_before_the_members_it_extracts() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong use(void);\n\
         int main(void) { printf(\"s=%ld use=%ld\\n\", s[0], use()); return 0; }\n",
    );
    case.write(
        "t.c",
        "#include <stdio.h>\nlong t(void) { return 7; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor t\"); }\n",
    );
    case.write(
        "c.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nextern long t(void);\n\
         long use(void) { return s[0] + t(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor c\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let lib = format!("libA_{driver}.a");
        for src in ["t", "c"] {
            case.run(driver, &["-O1", "-flto", "-fPIE", "-c", &format!("{src}.c"), "-o", &format!("{src}_{driver}.o")]);
        }
        case.run(&compiler_archiver(driver), &["rcs", &lib, &format!("t_{driver}.o"), &format!("c_{driver}.o")]);
        failures.push(case.check(
            driver,
            &format!("order_{driver}"),
            &["-flto", "-pie", "m.o", &lib],
            if driver == "gcc" {
                "ctor t\nctor c\ns=0 use=7\nneeded: \n"
            } else {
                "ctor c\nctor t\ns=0 use=7\nneeded: \n"
            },
            "the COMMON member is claimed before the member its reference extracts",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a static-library member GNU ld never loads is
/// linked: its constructor runs and its functions become non-null).
/// Input: compiler-generated (legacy `-fcommon` C under `-flto`: a
/// tentative definition in the program, a shared library defining the same
/// variable under Ubuntu's default `--as-needed`, and a later LTO static
/// library whose member has its own tentative (or weak) definition beside
/// other code; harness bucket `[gcc-lto pie] CTOR bald+ b.C1 & LOADED bald+
/// b.C1`, minimal config `gcc/pie/-/o.U/l.C1 n.D b.C1`, and `b.W` for the
/// member).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o c_ir.o -Wl,--as-needed libd.so
/// libA.a`: `libd.so`'s strong definition displaces `c_ir.o`'s COMMON
/// (`.res`: RESOLVED_DYN, `libd.so` needed), so when `libA.a` is read `s`
/// is defined and its member `cm_ir.o` (COMMON `s`, function `more`,
/// constructor `ctor cm`) is not loaded: `s=211 more=absent` (GCC 13 and
/// clang 18 LLVMgold). With a native `c.o` bald matches. The audit41 test
/// `gnu_clang_lto_ir_common_is_displaced_by_a_shared_definition` (a strong
/// archive definition, LLVMgold) passes since the 2026-11-11 20:09 push,
/// but its COMMON or weak member form still loads the member, with both
/// plugins: an incomplete repair.
///
/// bald loads `cm_ir.o` (it is claimed, `more` is non-null and `ctor cm`
/// runs) although it agrees that `libd.so` provides `s`.
///
/// Likely: crates/bald-resolve-extract-shadows / crates/bald-resolve-dso-commons
/// (the COMMON probe of an IR archive member after a shared definition
/// displaced the COMMON).
#[test]
fn gnu_lto_common_displaced_by_an_as_needed_library_probes_no_later_ir_member() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nextern long more(void) __attribute__((weak));\n\
         int main(void) {\n  printf(\"s=%ld\\n\", s[0]);\n\
         \x20 if (more) puts(\"more=present\"); else puts(\"more=absent\");\n  return 0;\n}\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("d.c", "long s[1] = {211};\n");
    case.write(
        "cm.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nlong more(void) { return s[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor cm\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (c, cm, lib) = (format!("c_{driver}.o"), format!("cm_{driver}.o"), format!("libA_{driver}.a"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "cm.c", "-o", &cm]);
        case.run(&compiler_archiver(driver), &["rcs", &lib, &cm]);
        failures.push(case.check(
            driver,
            &format!("displaced_{driver}"),
            &["-flto", "-pie", "m.o", &c, "-Wl,--as-needed", "libd.so", &lib],
            "s=211\nmore=absent\nneeded: libd.so\n",
            "the shared definition displaced the COMMON; the archive's COMMON member is not loaded",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the program reads a shared library's variable instead
/// of its own zero-initialized tentative definition, maps and initializes a
/// library GNU ld leaves out, and exports the name). Input:
/// compiler-generated (an `-flto` program whose libraries come before the
/// objects - `LDLIBS` early on the line, Ubuntu's default `--as-needed` -
/// where a later `-flto` object has a `-fcommon` tentative definition of a
/// variable the library also defines; harness bucket `[gcc-lto pie] CTOR
/// bald+ n.D & VIEW l.C1 bald=s:n.D gnu=s:zero & NEEDED bald+ n.D`, minimal
/// config `gcc/pie/-/l.Z/n.D l.C1`, also `[llvm-lto pie]`).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m_ir.o -Wl,--as-needed libd.so
/// c_ir.o`, `m_ir.o` calling `get`, `c_ir.o` holding COMMON `s` and `get`
/// returning `s[0]`, `libd.so` defining `s` (111, constructor `ctor d`):
/// the COMMON in a regular (IR) object prevails over the library's
/// definition read before it, and nothing else refers to `libd.so`: output
/// `get=0`, no `DT_NEEDED` on `libd.so` (GCC 13 and clang 18 LLVMgold).
/// This is the inverse of the open audit42 test where later *native*
/// objects use the name and GNU ld does need the library.
///
/// bald needs `libd.so` and binds `s` to it (`ctor d`, `get=111`, GCC is
/// told PREVAILING_DEF_IRONLY_EXP instead of PREVAILING_DEF_IRONLY).
///
/// Likely: crates/bald-link-lto-plugin runtime.rs (the post-plugin reload of
/// `--as-needed` libraries before the claimed file's position) with
/// crates/bald-resolve-dso-commons.
#[test]
fn gnu_lto_reload_does_not_bind_a_later_ir_common_to_an_earlier_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nlong get(void);\nint main(void) { printf(\"get=%ld\\n\", get()); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write(
        "d.c",
        "#include <stdio.h>\nlong s[1] = {111};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor d\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (m, c) = (format!("m_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &m]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("reload_{driver}"),
            &["-flto", "-pie", &m, "-Wl,--as-needed", "libd.so", &c],
            "get=0\nneeded: \n",
            "the later IR COMMON prevails; libd.so is not needed",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the program reads a weak library definition instead
/// of the strong one, and maps a library GNU ld leaves out). Input:
/// compiler-generated (legacy `-fcommon` C under `-flto`: the program's
/// tentative definition, then two shared libraries defining the variable,
/// the first weakly - a fallback `__attribute__((weak))` definition - and
/// under Ubuntu's default `--as-needed`; harness bucket `[gcc-lto pie] CTOR
/// bald+ n.W & VIEW s.D bald=n.W gnu=s.D & WINNER s bald=n.W gnu=s.D &
/// NEEDED bald+ n.W`, minimal config `gcc/pie/-/l.C1/n.W s.D`; the same
/// with a COMMON in the first library (`n.C`), with the second library
/// `--as-needed`, and in `-shared` links with the COMMON in another IR
/// object or archive member - 8 configs).
///
/// Rule (GNU ld 2.44, GCC 13 and clang 18 LLVMgold): `gcc -flto -pie m_ir.o
/// -Wl,--as-needed libw.so -Wl,--no-as-needed libd.so`, `m_ir.o` holding COMMON `s` and printing
/// it, `libw.so` a weak `s` (12, constructor `ctor w`), `libd.so` a strong
/// `s` (21): neither the weak nor a COMMON library definition displaces
/// the program's COMMON, the strong one does - `s` binds to `libd.so`
/// (`s=21`) and `libw.so` is not needed.
///
/// bald keeps `libw.so` (`ctor w` runs) and binds `s` to its weak
/// definition (`s=12`).
///
/// clang 18 LLVMgold IR matched GNU ld on bald 72dcae3ec and diverges the
/// same way since the upstream push that repaired the LLVMgold COMMON /
/// shared-definition model (bald binary of 2026-11-11 20:09; harness
/// `clang/pie/-/l.C1/n.W n.D` changed from a resolution-only difference to
/// this one) - an over-reach of that repair.
///
/// Likely: crates/bald-resolve-dso-commons (IR COMMON against weak vs
/// strong shared definitions) / crates/bald-link-lto-plugin `--as-needed`
/// demand.
#[test]
fn gnu_lto_common_is_displaced_by_a_strong_shared_definition_not_an_earlier_weak_one() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\n\
         int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write(
        "w.c",
        "#include <stdio.h>\n__attribute__((weak)) long s[1] = {12};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor w\"); }\n",
    );
    case.write("d.c", "long s[1] = {21};\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libw.so", "w.c", "-o", "libw.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("m_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("weak_lib_{driver}"),
            &["-flto", "-pie", &ir, "-Wl,--as-needed", "libw.so", "-Wl,--no-as-needed", "libd.so"],
            "s=21\nneeded: libd.so\n",
            "the strong library definition displaces the COMMON; the weak library is not needed",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the shared library's variable becomes another
/// library's weak fallback instead of its own zeroed storage; `s` is no
/// longer defined or exported by it). Input: compiler-generated (legacy
/// `-fcommon` C built into a shared library with `-flto`, linked against a
/// dependency that carries a weak default definition of the same variable,
/// named before the objects; harness bucket `[gcc-lto shared] VIEW l.C1
/// bald=s:n.W gnu=s:zero & ... WINNER s bald=n.W gnu=zero & DYNSYM s
/// bald=...UND gnu=...DEF`, minimal config `gcc/shared/-/o.U/n.W l.C1`, 16
/// configs, `--as-needed` or not, also `[llvm-lto shared]`; the `-pie` and
/// native-COMMON variants match GNU ld).
///
/// Rule (GNU ld 2.44): `gcc -flto -shared r.o libw.so c_ir.o -o
/// libout.so`, native `r.o` reading `s` (`rd`), `libw.so` defining a weak
/// `s` (12), `c_ir.o` a COMMON `s` and `get` returning `s[0]`: a regular object's COMMON prevails over a shared
/// library's (weak) definition, so `libout.so` defines and exports `s`, and
/// a program linked with `libout.so libw.so` prints `get=0 rd=0` (GCC 13
/// and clang 18 LLVMgold; bald matches with a native `c.o`).
///
/// bald leaves `s` undefined in `libout.so`, bound at run time to
/// `libw.so`'s weak definition: `get=12 rd=12` (clang: also without `r.o`).
///
/// Likely: crates/bald-resolve-dso-commons (IR COMMON against an earlier
/// weak shared definition in `-shared` output) / crates/bald-link-lto-plugin
/// resolution.
#[test]
fn gnu_lto_shared_output_ir_common_is_not_displaced_by_an_earlier_weak_library_definition() {
    let Some(case) = Case::new() else { return };
    case.write("w.c", "__attribute__((weak)) long s[1] = {12};\n");
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("r.c", "extern long s[];\nlong rd(void) { return s[0]; }\n");
    case.write(
        "p.c",
        "#include <stdio.h>\nlong get(void);\nlong rd(void);\n\
         int main(void) { printf(\"get=%ld rd=%ld\\n\", get(), rd()); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libw.so", "w.c", "-o", "libw.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-c", "r.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "p.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("c_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIC", "-c", "c.c", "-o", &ir]);
        let mut result = |linker: &str| -> String {
            let lib = format!("libout_{driver}_{linker}.so");
            let mut command = Command::new(driver);
            if driver == "clang" {
                command.arg("-fuse-ld=bfd");
            }
            let link = command
                .arg(format!("-B{}/{linker}/", case.dir.display()))
                .args(["-O1", "-flto", "-shared", &format!("-Wl,-soname,{lib}"), "r.o", "libw.so", &ir, "-o", &lib])
                .current_dir(&case.dir)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            if !link.status.success() {
                return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
            }
            let exe = format!("p_{driver}_{linker}");
            case.run("gcc", &["p.o", &lib, "libw.so", "-o", &exe]);
            let run = Command::new(case.dir.join(&exe)).env("LD_LIBRARY_PATH", &case.dir).output().unwrap();
            String::from_utf8_lossy(&run.stdout).into_owned()
        };
        if Path::new(GNU_LD).is_file() {
            assert_eq!(result("gnu"), "get=0 rd=0\n", "GNU ld 2.44 reference changed ({driver})");
        }
        let bald = result("bald");
        if bald != "get=0 rd=0\n" {
            failures.push(format!("{driver}: the IR COMMON must stay libout.so's own `s`: bald gave {bald:?}"));
        }
    }
    assert_clean(&failures);
}

/// Severity: crash (bald stops with `internal error: COPY relocation
/// provider is not a shared object`; with `-shared` it writes a library the
/// loader refuses). Input: compiler-generated (an `-flto` program forcing a
/// symbol with `-u` - as projects do to pull a registration variable - that
/// a shared library under Ubuntu's default `--as-needed` defines and a
/// later `-flto` object declares as a `-fcommon` tentative definition;
/// harness bucket `[gcc-lto pie +U] CRASH bald link`, minimal config
/// `gcc/pie/U/l.U/n.D l.C1`, 4 configs (weak main reference, IR archive
/// member COMMON), and `[gcc-lto shared +U] ... OUTPUT other & NEEDED bald-
/// n.D` for `-shared`; clang 18 LLVMgold IR fails the same way since the
/// 2026-11-11 20:09 push, `[llvm-lto pie +U] CRASH bald link`).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie -Wl,-u,s m_ir.o -Wl,--as-needed
/// libd.so c_ir.o` (`m_ir.o` printing `s[0]`, `libd.so` defining `s` =
/// 111, `c_ir.o` a COMMON `s` and `get`; GCC 13 or clang 18 LLVMgold): the
/// link succeeds, `libd.so` is
/// needed and the program prints `s=111 get=111`; with `-shared` (and an
/// `entry` instead of `main`) the library loads and prints the same.
///
/// bald: the `-pie` link fails with the internal error, the `-shared` one
/// drops `libd.so` from DT_NEEDED and leaves `s` unresolved, so `dlopen`
/// fails (`undefined symbol: s`).
///
/// Likely: crates/bald-resolve-dso-commons / the copy-relocation planner
/// (a forced root whose IR COMMON was displaced by a reloaded `--as-needed`
/// definition is planned as a copy from a non-shared provider).
#[test]
fn gnu_lto_forced_root_displaced_ir_common_links_against_the_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\n\
         int main(void) { printf(\"s=%ld get=%ld\\n\", s[0], get()); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("d.c", "long s[1] = {111};\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (m, c) = (format!("m_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &m]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("forced_{driver}"),
            &["-flto", "-pie", "-Wl,-u,s", &m, "-Wl,--as-needed", "libd.so", &c],
            "s=111 get=111\nneeded: libd.so\n",
            "the link succeeds against libd.so",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a static-library member GNU ld never loads is
/// linked: its constructor runs and its functions become non-null).
/// Input: compiler-generated (legacy `-fcommon` C: a program that only
/// weakly references a variable, and inside `--start-group`/`--end-group`
/// (as circular-dependency builds use) an `-flto` static library whose
/// member has a tentative or weak definition of it, followed by a native
/// object with its own tentative definition; harness bucket `[gcc-lto pie
/// +G] CTOR bald+ b.C1 & LOADED bald+ b.C1`, minimal config
/// `gcc/pie/G/o.WU/b.C1 o.C1`, 10 configs with `b.W` and `-shared`, also
/// clang LLVMgold; without the group, with a strong main reference or with
/// a native member bald matches).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o -Wl,--start-group libA.a c.o
/// -Wl,--end-group`, `m.o` weakly referencing `s`, `libA.a` = [`cm_ir.o`:
/// COMMON `s`, `more`, constructor `ctor cm`], native `c.o` a COMMON `s`:
/// the weak reference extracts nothing, and when the group is rescanned `s`
/// is a COMMON that a COMMON (or weak) member does not replace, so
/// `cm_ir.o` is not loaded (no plugin input at all): `s=0 more=absent`.
///
/// bald claims and links `cm_ir.o` (`ctor cm`, `more` non-null; GCC is
/// told RESOLVED_EXEC for its `s` and UNDEF for its own `more`).
///
/// Likely: crates/bald-resolve-extract-shadows (group-rescan COMMON probe of
/// IR members) / crates/bald-resolve-extract group revisit.
#[test]
fn gnu_lto_group_rescan_does_not_load_an_ir_common_member_for_a_later_native_common() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[] __attribute__((weak));\n\
         extern long more(void) __attribute__((weak));\n\
         int main(void) {\n  printf(\"s=%ld\\n\", s ? s[0] : -1L);\n\
         \x20 puts(more ? \"more=present\" : \"more=absent\");\n  return 0;\n}\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write(
        "cm.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nlong more(void) { return s[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor cm\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "c.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (ir, lib) = (format!("cm_{driver}.o"), format!("libA_{driver}.a"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "cm.c", "-o", &ir]);
        case.run(&compiler_archiver(driver), &["rcs", &lib, &ir]);
        failures.push(case.check(
            driver,
            &format!("group_{driver}"),
            &["-flto", "-pie", "m.o", "-Wl,--start-group", &lib, "c.o", "-Wl,--end-group"],
            "s=0\nmore=absent\nneeded: \n",
            "the group rescan loads no COMMON-only IR member",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the program reads its zeroed COMMON instead of the
/// shared library's initialized definition GNU ld binds it to). Input: compiler-generated
/// (libraries placed before the objects under Ubuntu's default
/// `--as-needed`, an `-flto` object with a weak default definition of a
/// variable and a later `-fcommon` tentative definition of it, IR or
/// native; harness bucket `[gcc-lto pie] VIEW l.C1 bald=s:zero gnu=s:n.D &
/// ... WINNER s bald=zero gnu=n.D`, minimal config `gcc/pie/-/o.U/n.D l.W
/// l.C1`, also with a native `o.C1` and with clang LLVMgold).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o -Wl,--as-needed libd.so w_ir.o
/// c_ir.o`, `m.o` printing `s[0]`, `libd.so` defining `s` (111), `w_ir.o`
/// a weak `s` (5), `c_ir.o` a COMMON `s`: the COMMON displaces the IR weak
/// definition, and when GNU ld reloads the inputs after the plugin the
/// library's definition takes the COMMON's place: `s=111`, `libd.so`
/// needed (GCC 13 and clang 18 LLVMgold).
///
/// bald keeps the COMMON (`s=0`). The audit41 test
/// `gnu_lto_rescan_upgrades_a_common_that_displaced_an_ir_weak_definition`
/// (the same upgrade by a later archive member) passes since the
/// 2026-11-11 20:09 push; the upgrade by an earlier `--as-needed` shared
/// library is still missing.
///
/// Likely: crates/bald-link-lto-plugin runtime.rs (post-plugin reload of
/// `--as-needed` libraries) with crates/bald-resolve-dso-commons.
#[test]
fn gnu_lto_reload_lets_an_earlier_as_needed_library_replace_a_common_that_displaced_an_ir_weak_definition() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nint main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write("d.c", "long s[1] = {111};\n");
    case.write("w.c", "__attribute__((weak)) long s[1] = {5};\nlong w(void) { return s[0]; }\n");
    case.write("c.c", "__attribute__((common)) long s[1];\nlong c(void) { return s[0]; }\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (w, c) = (format!("w_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "w.c", "-o", &w]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("upgrade_{driver}"),
            &["-flto", "-pie", "m.o", "-Wl,--as-needed", "libd.so", &w, &c],
            "s=111\nneeded: libd.so\n",
            "the reloaded library replaces the COMMON that displaced the IR weak definition",
        ));
    }
    assert_clean(&failures);
}
