#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-42 GNU-personality LTO plugin audit: replay of the round-36..41
//! `cvz36.py` / `cvz38.py` / `cvz39.py` seed lists against the repairs
//! a0a2d1be2, 4567dbb03, 9fe259cd5, 08831d85c and f08cf545a, and fresh
//! fuzzing (`cvz42.py`), reduced by hand.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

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
        Self::with_gnu(Path::new(GNU_LD))
    }

    fn with_gnu(reference: &Path) -> Option<Self> {
        if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
            eprintln!("skipping: gcc or ar unavailable");
            return None;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("gnu", reference.to_path_buf())] {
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

    /// `<driver> -B<linker>/ -L. <args>`, then runs the program: its output
    /// followed by `needed: <DT_NEEDED other than libc>`, or `link failed:
    /// <diagnostics>`.
    fn link_and_run(&self, linker: &str, driver: &str, out: &str, args: &[&str]) -> String {
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        let link = command
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-L.")
            .args(args)
            .arg(format!("-Wl,-rpath,{}", self.dir.display()))
            .arg("-o")
            .arg(out)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let run = Command::new(self.dir.join(out)).current_dir(&self.dir).output().unwrap();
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

/// Severity: runtime (the program reads the shared library's copy of a
/// variable instead of the weak definition GNU ld links; the exported
/// symbol's size and binding change). Input: compiler-generated (an
/// `-fcommon` tentative definition and a later `__attribute__((weak))`
/// initialized definition in native objects, a shared library defining the
/// same variable between them, and any `-flto` object on the line; round-40
/// `cvz38.py` x86-64 LLVMgold seed 5059, which matched GNU ld in round 40,
/// re-run and reduced; GCC 13 `-flto`, `-pie`/`-no-pie` and `--as-needed`
/// behave the same, as does AArch64).
///
/// Rule (GNU ld 2.44): `gcc -flto a.o i_ir.o m.o -ld w.o` (`a.o`: COMMON
/// `long va[2]`; `i_ir.o`: an unrelated IR object; `libd.so`: `long va[4] =
/// {102}`; `w.o`: weak `long va[1] = {203}`; `m.o` prints `va[0]`). The
/// weak definition in `w.o` replaces the COMMON when `w.o` is read, so `va`
/// is an ordinary regular definition by the time the plugin's post-LTO
/// reload of the libraries re-reads `libd.so`, and a shared definition does
/// not displace it: `va 203`, `.dynsym` `va` is `WEAK` with size 8. Without
/// `w.o` the reload does let `libd.so` displace the COMMON (`va 102`, as
/// audit39_gnures' `gnu_lto_post_plugin_library_reload_displaces_a_later_native_common`
/// requires), and bald matches that, a strong `w.o`, an IR weak `w.o`, and
/// the same link without any IR object.
///
/// bald lets the reloaded library displace the symbol anyway: `va 102`,
/// `.dynsym` `va` is `GLOBAL` with the library's size 32 (copy relocation).
///
/// Likely: crates/bald-lto-rescan/src/reload.rs and the GNU COMMON/shared
/// replay in crates/bald-resolve-dso-commons (the post-plugin reload treats
/// the original COMMON as still COMMON although a later native weak
/// definition replaced it).
#[test]
fn gnu_lto_reloaded_library_does_not_displace_a_common_a_later_native_weak_definition_replaced() {
    let Some(case) = Case::new() else { return };
    case.write("a.c", "long va[2];\n");
    case.write("i.c", "int ir_unrelated;\n");
    case.write("d.c", "long va[4] = {102};\n");
    case.write("w.c", "__attribute__((weak)) long va[1] = {203};\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long va[];\nint main(void) { printf(\"va %ld\\n\", va[0]); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "a.c", "w.c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("i_{driver}.o");
        case.run(driver, &["-O1", "-fPIE", "-flto", "-c", "i.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("weak_{driver}"),
            &["-O1", "-pie", "-flto", "-Wl,--no-as-needed", "a.o", &ir, "m.o", "-ld", "w.o"],
            "va 203\nneeded: libd.so\n",
            "w.o's weak definition replaced the COMMON before the reload, so libd.so must not displace it",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (static constructors run in a different order).
/// Input: compiler-generated (a `-flto` static library inside
/// `--start-group`/`--end-group`, as circular-dependency builds and
/// autotools/CMake `LINK_GROUP` use, whose member is only needed by an
/// object after it; found while probing the a0a2d1be2 group-revisit repair,
/// which these sorted-constructor fuzzers cannot see; GCC 13 and clang 18
/// LLVMgold behave the same).
///
/// Rule (GNU ld 2.44): `gcc -flto -Wl,--start-group libf.a m.o
/// -Wl,--end-group x.o` (`libf.a(f.o)`: IR `fnf` and `ctor f`; native `m.o`
/// calling `fnf` with `ctor m`; native `x.o` with `ctor x`). Nothing needs
/// `libf.a` on its first read; the group's second pass extracts `f.o`, so
/// it is claimed after `m.o`, and the plugin's output takes the place of
/// that first claimed file: `.init_array` runs `ctor m, ctor f, ctor x`
/// (docs/compatibility.md: "The plugin's objects take the place of the first
/// claimed IR file ... so `.init_array` ... follow GNU ld's order"). The
/// same member compiled natively gives that order in bald too, and a member
/// probed only for a COMMON on the group's second pass (the a0a2d1be2 repair)
/// is placed correctly.
///
/// bald places the LTO output at the archive's first read, before `m.o`:
/// `ctor f, ctor m, ctor x`. The same happens for a member the second pass
/// extracts to upgrade a COMMON.
///
/// Likely: crates/bald-link-lto-generated/src/index_order.rs (`ranks`: the
/// group-revisit load position recorded for probed members is not applied
/// to members extracted on the revisit) with crates/bald-link-lto-select.
#[test]
fn gnu_lto_output_of_a_member_the_group_rescan_extracts_follows_the_objects_before_it() {
    let Some(case) = Case::new() else { return };
    case.write(
        "f.c",
        "#include <stdio.h>\nlong fnf(void) { return 5; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor f\"); }\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nlong fnf(void);\n__attribute__((constructor)) static void c(void) { puts(\"ctor m\"); }\n\
         int main(void) { printf(\"%ld\\n\", fnf()); return 0; }\n",
    );
    case.write("x.c", "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"ctor x\"); }\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c", "x.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("f_{driver}.o");
        let archive = format!("libf_{driver}.a");
        case.run(driver, &["-O1", "-fPIE", "-flto", "-c", "f.c", "-o", &ir]);
        case.run("ar", &["rcs", &archive, &ir]);
        failures.push(case.check(
            driver,
            &format!("group_{driver}"),
            &["-O1", "-pie", "-flto", "-Wl,--start-group", &archive, "m.o", "-Wl,--end-group", "x.o"],
            "ctor m\nctor f\nctor x\n5\nneeded: \n",
            "f.o is claimed on the group's second pass, after m.o",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (a static-library member GNU ld links is left out:
/// its constructor does not run, and with GCC its function stays null).
/// Input: compiler-generated (`-fcommon` tentative definition in the
/// program, a `-flto` static library inside `--start-group` whose member
/// defines the variable weakly, and a later `-flto` static library with the
/// real definition; found while probing the a0a2d1be2 group-revisit repair;
/// GCC 13 and clang 18 LLVMgold, also with the second library inside the
/// group or an IR COMMON-only member in place of the weak one).
///
/// Rule (GNU ld 2.44): `gcc -flto -Wl,--start-group libw.a m.o
/// -Wl,--end-group libs.a` (`m.o`: COMMON `long va[2]`, weak references to
/// `gs`/`gw`, `ctor m`; `libw.a(w.o)`: IR weak `va = 404`, `gw`, `ctor w`;
/// `libs.a(s.o)`: IR `va = 303`, `gs`, `ctor s`). On the group's second
/// pass `va` is COMMON, so GNU ld looks inside `w.o` for a definition and
/// the plugin claims it (the COMMON probe of audit29_common); only
/// afterwards does `libs.a` upgrade the COMMON with `s.o`. A legacy GCC
/// claim hook keeps `w.o`: `ctor w`, `303 3 4`. GCC's claim-file-v2 hook
/// receives `known_used = false` and discards the probe: no `ctor w`,
/// `303 3 -1`. LLVMgold keeps the constructor: `ctor w`, `303 3 -1`.
/// Compare with the installed plugin's GNU reference so both GCC hook
/// generations retain exact constructor, value and weak-binding checks.
/// In particular, LLVMgold must see the group-end probe before `s.o`
/// upgrades the COMMON; probing against final definitions loses `ctor w`.
#[test]
fn gnu_lto_group_rescan_probes_an_ir_member_before_a_later_archive_upgrades_the_common() {
    let Some(linker) = bald_test_support_elf::elf_script::system_ld() else {
        eprintln!("skipping: GNU reference unavailable for plugin-dependent probe behavior");
        return;
    };
    let reference = std::fs::canonicalize(linker).ok().or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| std::fs::canonicalize(dir.join(linker)).ok())
    });
    let Some(reference) = reference else { panic!("cannot locate GNU reference {linker}") };
    let Some(case) = Case::with_gnu(&reference) else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nlong va[2];\nlong gs(void) __attribute__((weak));\nlong gw(void) __attribute__((weak));\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor m\"); }\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", va[0], gs ? gs() : -1L, gw ? gw() : -1L); return 0; }\n",
    );
    case.write(
        "w.c",
        "#include <stdio.h>\n__attribute__((weak)) long va[1] = {404};\nlong gw(void) { return 4; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor w\"); }\n",
    );
    case.write(
        "s.c",
        "#include <stdio.h>\nlong va[1] = {303};\nlong gs(void) { return 3; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        for name in ["w", "s"] {
            let ir = format!("{name}_{driver}.o");
            case.run(driver, &["-O1", "-fPIE", "-flto", "-c", &format!("{name}.c"), "-o", &ir]);
            case.run("ar", &["rcs", &format!("lib{name}_{driver}.a"), &ir]);
        }
        let (weak, strong) = (format!("libw_{driver}.a"), format!("libs_{driver}.a"));
        let args = ["-O1", "-pie", "-flto", "-Wl,--start-group", &weak, "m.o", "-Wl,--end-group", &strong];
        let expected = case.link_and_run("gnu", driver, &format!("probe_{driver}.gnu"), &args);
        let known: &[&str] = match driver {
            "gcc" => &["ctor m\nctor s\nctor w\n303 3 4\nneeded: \n", "ctor m\nctor s\n303 3 -1\nneeded: \n"],
            _ => &["ctor m\nctor w\nctor s\n303 3 -1\nneeded: \n"],
        };
        assert!(known.contains(&expected.as_str()), "GNU reference probe behavior changed ({driver}): {expected:?}");
        let bald = case.link_and_run("bald", driver, &format!("probe_{driver}.bald"), &args);
        if bald != expected {
            failures.push(format!("probe_{driver}: group-end IR probe: GNU gave {expected:?}, bald gave {bald:?}"));
        }
    }
    assert_clean(&failures);
}

/// Severity: runtime (a library GNU ld records in `DT_NEEDED` is dropped: it
/// is not loaded, its weakly referenced function stays null, and the
/// program does not export the variable the library defines). Input:
/// compiler-generated (one `-flto` object first, then a shared library under
/// Ubuntu's default `--as-needed`, then ordinary objects that define and
/// use a name the library also defines - libraries placed before the
/// objects, as `LDLIBS` early on the line gives; found by `cvz42.py` x86-64
/// LTO seed 106 (`-shared`), reduced; GCC 13 `-flto` and clang 18 LLVMgold,
/// `-pie` and `-shared` outputs behave the same).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie u_ir.o -Wl,--as-needed -ld s.o m.o`
/// (`u_ir.o`: an unrelated IR object; `libd.so`: `long va[4] = {104}` and
/// `dfn4`; native `s.o`: `long va[1] = {206}`; native `m.o` prints `va[0]`
/// and whether the weak `dfn4` is set). On the first read nothing
/// references `va`, so `libd.so` is not needed; once the plugin has added
/// its objects GNU ld reloads the libraries after the first claimed file
/// (`u_ir.o`), and by then the regular `m.o` references `va`, which
/// `libd.so` defines, so the library becomes needed (the binding stays with
/// `s.o`, and `va` is exported): `206 d4`, `libd.so` needed. Without
/// `u_ir.o`, with the IR object after the objects, or with `s.o` before the
/// library, GNU ld leaves `libd.so` out, and bald matches all of those.
/// (Not audit40_projects'
/// `gnu_thinlto_reload_needs_an_as_needed_library_defining_a_weak_ir_default`,
/// whose reference comes from a ThinLTO generated object to a weak IR
/// default: here every reference and definition is native.)
///
/// bald leaves `libd.so` out: `206 -`, no `DT_NEEDED`, `va` not exported.
///
/// Likely: crates/bald-lto-rescan/src/reload.rs (`preserve`: the reload's
/// `--as-needed` demand probes only original IR references, never regular
/// objects' references to a name a later regular object defines).
#[test]
fn gnu_lto_reload_needs_an_as_needed_library_defining_a_name_later_native_objects_define_and_use() {
    let Some(case) = Case::new() else { return };
    case.write("u.c", "int ir_unrelated;\n");
    case.write("d.c", "long va[4] = {104};\nint dfn4(void) { return 4; }\n");
    case.write("s.c", "long va[1] = {206};\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long va[];\nint dfn4(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %s\\n\", va[0], dfn4 ? \"d4\" : \"-\"); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "s.c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("u_{driver}.o");
        case.run(driver, &["-O1", "-fPIE", "-flto", "-c", "u.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("reload_{driver}"),
            &["-O1", "-pie", "-flto", &ir, "-Wl,--as-needed", "-ld", "-Wl,--no-as-needed", "s.o", "m.o"],
            "206 d4\nneeded: libd.so\n",
            "the post-plugin reload finds m.o's reference to va, which libd.so defines",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (calls reach a static-library member's weak function
/// instead of the shared library's, and the program exports and interposes
/// it). Input: compiler-generated (`-fcommon` tentative definitions in the
/// program and in a `gcc -flto` static-library member that also carries a
/// weak default implementation of a function a shared library provides;
/// found by `cvz42.py` x86-64 LTO seed 182, reduced).
///
/// Rule (GNU ld 2.44): `gcc -flto -pie m.o -ld libp.a` (`m.o`: COMMON `long
/// vb[1]`, calls `fn`; `libd.so`: `fn` printing `fn lib`; `libp.a(p.o)`: IR
/// COMMON `vb`, a weak `fn` printing `fn member`, `g4` calling `fn`, and a
/// constructor). `vb` is COMMON when `libp.a` is read, so GNU ld looks
/// inside `p.o` and the GCC plugin claims it (the COMMON probe of
/// audit29_common): the member's code is kept, but none of its symbols were
/// entered, and its `get_symbols` answers come from the global table, where
/// `fn` is defined by `libd.so`: the resolution file lists `fn` as
/// `PREEMPTED_REG` (only `g4`, which nothing else defines, is `UNDEF`). GCC
/// drops the weak body: `ctor 4`, `fn lib` twice, `0`. With `-ld` after
/// `libp.a`, or for LLVMgold, bald matches.
///
/// bald answers `UNDEF` for the probed member's `fn` (the a0a2d1be2
/// "legacy probe" path answers `UNDEF` whenever no IR or native winner is
/// recorded, without consulting the shared definition), so GCC keeps the
/// weak `fn` as a definition, the program exports it and both calls print
/// `fn member`.
///
/// Likely: crates/bald-lto-resolution/src/lib.rs (`resolve_one`: `None if
/// legacy_probe => LDPR_UNDEF` ignores dynamic definitions; GNU ld answers
/// `PREEMPTED_REG` for any name defined outside the probed file).
#[test]
fn gnu_gcc_lto_common_probe_member_weak_definition_yields_to_a_shared_library() {
    let Some(case) = Case::new() else { return };
    if !case.lto("gcc") {
        eprintln!("skipping: gcc LTO unavailable");
        return;
    }
    case.write("d.c", "#include <stdio.h>\nvoid fn(void) { puts(\"fn lib\"); }\n");
    case.write(
        "p.c",
        "#include <stdio.h>\n__attribute__((weak)) void fn(void) { puts(\"fn member\"); }\nlong vb[2];\n\
         long g4(void) { fn(); return vb[0]; }\n__attribute__((constructor)) static void c(void) { puts(\"ctor 4\"); }\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nvoid fn(void);\nlong vb[1];\nlong g4(void) __attribute__((weak));\n\
         int main(void) { fn(); printf(\"%ld\\n\", g4 ? g4() : -1L); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "p.c", "-o", "p_ir.o"]);
    case.run("ar", &["rcs", "libp.a", "p_ir.o"]);
    assert_clean(&[case.check(
        "gcc",
        "probe_weak",
        &["-O1", "-pie", "-flto", "m.o", "-ld", "libp.a"],
        "ctor 4\nfn lib\nfn lib\n0\nneeded: libd.so\n",
        "the probed member's weak fn is PREEMPTED_REG by libd.so's definition",
    )]);
}

/// Severity: wrong-output (an extra `DT_NEEDED`: the loader maps a library
/// GNU ld drops, its weakly referenced function becomes non-null, and
/// packaging tools record a dependency). Input: compiler-generated (an
/// `-flto` static library inside `--start-group`/`--end-group` whose member
/// calls a function both the program and an `--as-needed` shared library
/// in the group define; found by `cvz42.py` x86-64 LTO seed 224, reduced;
/// GCC 13 `-flto` and clang 18 LLVMgold behave the same).
///
/// Rule (GNU ld 2.44): `gcc -flto -no-pie -Wl,--as-needed
/// -Wl,--start-group liba.a -ld2 m.o -Wl,--end-group` (`liba.a(a.o)`: IR
/// `va` and `g0` calling `fn`; `libd2.so`: a weak `fn` and `dfn1`; native
/// `m.o` defining `fn`, using `va` and weakly referencing `dfn1`). Nothing
/// references `fn` when `libd2.so` is read, so it is not needed; `a.o` is
/// extracted only on the group's second pass, after `m.o` has defined
/// `fn`, and a group revisits archives, not shared libraries: `fn m`, `300
/// 1 -`, no `libd2.so`. With `a.o` compiled natively bald agrees.
///
/// bald records `libd2.so` in `DT_NEEDED` (`300 1 d1`): the IR member's
/// reference to `fn` is counted as if it were read at the archive's first
/// position, before the library. (Same group-revisit chronology as
/// `gnu_lto_output_of_a_member_the_group_rescan_extracts_follows_the_objects_before_it`,
/// here in the plugin-time `--as-needed` demand rather than the output
/// order.)
///
/// Likely: crates/bald-link-lto-plugin runtime.rs / crates/bald-lto-rescan
/// with crates/bald-resolve-extract-demand (`demanded` places an IR member
/// extracted on a group's second pass at the archive's first read).
#[test]
fn gnu_lto_group_rescan_member_reference_does_not_need_an_earlier_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write("a.c", "void fn(void);\nlong va[4] = {300};\nlong g0(void) { fn(); return 1; }\n");
    case.write(
        "d.c",
        "#include <stdio.h>\n__attribute__((weak)) void fn(void) { puts(\"fn d\"); }\nint dfn1(void) { return 1; }\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long va[];\nvoid fn(void) { puts(\"fn m\"); }\nlong g0(void) __attribute__((weak));\n\
         int dfn1(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %ld %s\\n\", va[0], g0 ? g0() : -1L, dfn1 ? \"d1\" : \"-\"); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd2.so"]);
    case.run("gcc", &["-O1", "-fno-pie", "-c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (ir, archive) = (format!("a_{driver}.o"), format!("liba_{driver}.a"));
        case.run(driver, &["-O1", "-fno-pie", "-flto", "-c", "a.c", "-o", &ir]);
        case.run("ar", &["rcs", &archive, &ir]);
        failures.push(case.check(
            driver,
            &format!("group_{driver}"),
            &[
                "-O1",
                "-no-pie",
                "-flto",
                "-Wl,--as-needed",
                "-Wl,--start-group",
                &archive,
                "-ld2",
                "m.o",
                "-Wl,--end-group",
            ],
            "fn m\n300 1 -\nneeded: \n",
            "a.o is read on the group's second pass, after m.o defined fn",
        ));
    }
    assert_clean(&failures);
}
