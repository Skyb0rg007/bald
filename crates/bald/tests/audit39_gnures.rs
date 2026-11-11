#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-39 GNU-personality resolution audit: the round-38 `cvz38.py`
//! fuzzer re-run for LLVMgold (`clang -flto -fuse-ld=bfd`), AArch64 and
//! RISC-V, plus the round-39 `cvz39.py` fuzzer (functions and data with
//! strong, weak, IFUNC and versioned definitions over objects, plain, thin
//! and whole archives and shared libraries with version scripts; exe and
//! shared outputs with `-Bsymbolic`, `--dynamic-list`, `--export-dynamic`,
//! `--default-symver`, `-z defs`, `-z muldefs`, `--push-state`, groups),
//! reduced by hand.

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

    /// `<driver> -B<linker>/ -L. <args>`, then runs the program: its output,
    /// or `link failed: <diagnostics>`.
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
        String::from_utf8_lossy(&run.stdout).into_owned()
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

fn assert_clean(failures: &[String]) {
    let failures: Vec<_> = failures.iter().filter(|f| !f.is_empty()).collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: rejection (GCC LTO) and runtime (LLVMgold). Input:
/// compiler-generated (a weak default `hook` in an `-flto` object and a
/// strong override in a static library, all inside `--start-group`;
/// `cvz38.py` x86-64 LLVMgold seed 5156, reduced).
///
/// Rule (GNU ld 2.44): `-Wl,--start-group libfa.a fm.o fw.o
/// -Wl,--end-group` with `fm.o` (native) calling `hook`, `fw.o` an IR
/// object with a weak `hook` and `libfa.a(fa.o)` a strong `hook`. The first
/// pass over `libfa.a` comes before any reference; by the group's second
/// pass the IR object defines `hook` (weakly), so GNU ld extracts nothing
/// and the program prints `hook weak lto` (with `gcc -flto` and with
/// `clang -flto`). Without LTO bald does the same.
///
/// bald extracts `fa.o` on the rescan: with GCC it then reports `duplicate
/// symbol: hook` between `libfa.a(fa.o)` and the LTRANS object (the link
/// is refused), with LLVMgold the program prints `hook strong archive`.
///
/// Likely: the group rescan of IR definitions (crates/bald-lto-rescan
/// groups.rs, crates/bald-resolve-group-passes) counts a weak IR definition
/// as leaving the name undefined for the archive's next pass.
#[test]
fn gnu_lto_weak_ir_definition_in_a_group_stops_the_rescan_extracting_a_strong_member() {
    let Some(case) = Case::new() else { return };
    case.write("fa.c", "#include <stdio.h>\nvoid hook(void) { puts(\"hook strong archive\"); }\n");
    case.write("fm.c", "void hook(void);\nint main(void) { hook(); return 0; }\n");
    case.write("fw.c", "#include <stdio.h>\n__attribute__((weak)) void hook(void) { puts(\"hook weak lto\"); }\n");
    case.run("gcc", &["-O2", "-c", "fa.c", "fm.c"]);
    case.run("ar", &["rcs", "libfa.a", "fa.o"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("fw_{driver}.o");
        case.run(driver, &["-O2", "-flto", "-c", "fw.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("group_{driver}"),
            &["-O2", "-flto", "-Wl,--start-group", "libfa.a", "fm.o", &ir, "-Wl,--end-group"],
            "hook weak lto\n",
            "the group rescan must not extract a member for a name the IR object defines weakly",
        ));
    }
    assert_clean(&failures);
}

/// Severity: runtime (the program reads its own zeroed COMMON instead of
/// the library's value; the library is missing from DT_NEEDED). Input:
/// compiler-generated (`-fcommon` tentative definition in a native object
/// after a shared library that defines the name, with an unrelated `-flto`
/// object first; `cvz38.py` x86-64 LLVMgold seed 5062, reduced).
///
/// Rule (GNU ld 2.44): `gcc -flto o2.o -ld m2.o` with `o2.o` an IR object
/// (`helper`), `libd.so` defining `long vb[1] = {112}` and native `m2.o`
/// holding the COMMON `vb`. GNU ld reloads the libraries after the first
/// claimed file once the plugin has added its objects, so `libd.so` is
/// read again after `m2.o`, its definition displaces the COMMON (as for
/// `m2.o -ld` without LTO) and the program prints `vb 112 7`, `libd.so`
/// needed. The same holds under `--as-needed`, and for LLVMgold.
///
/// bald keeps `m2.o`'s COMMON (`vb 0 7`, no `libd.so` in DT_NEEDED) for GCC
/// (both spellings) and for LLVMgold under `--as-needed` (without it the
/// LLVMgold link matches). Not audit36's
/// `gnu_lto_rescan_does_not_revisit_an_as_needed_library_before_the_ir_objects`:
/// here the library comes after the claimed file.
///
/// Likely: crates/bald-resolve-dso-commons replay.rs (the COMMON/shared
/// replay does not model the post-plugin reload of libraries after the
/// first claimed file) with crates/bald-lto-rescan.
#[test]
fn gnu_lto_post_plugin_library_reload_displaces_a_later_native_common() {
    let Some(case) = Case::new() else { return };
    case.write("d.c", "long vb[1] = {112};\n");
    case.write(
        "m2.c",
        "#include <stdio.h>\n__attribute__((common)) long vb[1];\nint helper(void);\n\
         int main(void) { printf(\"vb %ld %d\\n\", vb[0], helper()); return 0; }\n",
    );
    case.write("o2.c", "int helper(void) { return 7; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m2.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("o2_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "o2.c", "-o", &ir]);
        let lines: &[(&str, &[&str])] =
            &[("plain", &["-ld"]), ("as_needed", &["-Wl,--as-needed", "-ld", "-Wl,--no-as-needed"])];
        for (label, lib) in lines {
            if driver == "clang" && *label == "plain" {
                // Already matches GNU ld; kept out so the test names the gaps.
                continue;
            }
            let mut args = vec!["-O1", "-pie", "-flto", &ir];
            args.extend_from_slice(lib);
            args.push("m2.o");
            failures.push(case.check(
                driver,
                &format!("{label}_{driver}"),
                &args,
                "vb 112 7\n",
                "the reloaded library's definition must displace the later COMMON",
            ));
        }
    }
    assert_clean(&failures);
}

/// Severity: runtime (an archive member GNU ld leaves out is linked and
/// its constructor and value are used). Input: compiler-generated
/// (`-fcommon` tentative definition; `cvz38.py` riscv64 seed 8028, reduced;
/// the same on x86-64 and AArch64).
///
/// Rule (GNU ld 2.44): `gcc -pie libw.a m.o -ld libs.a` with `m.o` holding
/// the COMMON `vb`, `libd.so` defining `vb` (`114`), `libs.a(s.o)` a strong
/// `vb` (`316`) with a constructor, and `libw.a(w.o)` any definition of
/// `vb` (weak, strong or COMMON) that is never extracted because nothing
/// references `vb` when `libw.a` is scanned. The library's definition
/// displaces the COMMON, so `vb` is defined when `libs.a` is scanned and
/// nothing is extracted: GNU ld prints `vb 114` (with or without
/// `--as-needed`, or `libs.a` in a group). bald does the same without
/// `libw.a`.
///
/// With `libw.a` first on the line bald extracts `libs.a(s.o)` and prints
/// `ctor s`, `vb 316`: the earlier archive that also provides `vb` sends
/// the name down the GNU scan-order re-drain, which upgrades the COMMON
/// from `libs.a` without seeing that `libd.so` displaced it.
///
/// Likely: crates/bald-resolve-scan-order (re-drain in GNU scan order) with
/// the COMMON/shared displacement of crates/bald-resolve-dso-commons.
#[test]
fn gnu_unextracted_earlier_provider_does_not_let_an_archive_upgrade_a_common_a_library_displaced() {
    let Some(case) = Case::new() else { return };
    case.write("w.c", "__attribute__((weak)) long vb[1] = {212};\n");
    case.write("w2.c", "long vb[1] = {213};\n");
    case.write(
        "m.c",
        "#include <stdio.h>\n__attribute__((common)) long vb[1];\n\
         int main(void) { printf(\"vb %ld\\n\", vb[0]); return 0; }\n",
    );
    case.write("d.c", "long vb[1] = {114};\n");
    case.write(
        "s.c",
        "#include <stdio.h>\nlong vb[1] = {316};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "w.c", "w2.c", "m.c", "s.c"]);
    case.run("ar", &["rcs", "libw.a", "w.o"]);
    case.run("ar", &["rcs", "libw2.a", "w2.o"]);
    case.run("ar", &["rcs", "libs.a", "s.o"]);
    let failures = [
        case.check(
            "gcc",
            "weak_first",
            &["-pie", "libw.a", "m.o", "-ld", "libs.a"],
            "vb 114\n",
            "libd.so displaced the COMMON, so libs.a must not be extracted",
        ),
        case.check(
            "gcc",
            "strong_first_as_needed",
            &["-pie", "libw2.a", "m.o", "-Wl,--as-needed", "-ld", "libs.a"],
            "vb 114\n",
            "libd.so displaced the COMMON, so libs.a must not be extracted",
        ),
    ];
    assert_clean(&failures);
}

/// Severity: runtime (the call reaches the wrong library; the first library
/// is missing from DT_NEEDED). Input: compiler-generated (an `-flto`
/// program and two shared libraries built with the same version script
/// that both define `f1`, the first under `--as-needed`, as in
/// `-Wl,--as-needed -lfoo -Wl,--no-as-needed -lbar`; `cvz39.py` x86-64 LTO
/// seed 1048, reduced).
///
/// Rule (GNU ld 2.44): `gcc -flto mm.o -Wl,--as-needed -lS1
/// -Wl,--no-as-needed -lS3` (IR `mm.o` calls `f1`; `libS1.so` and
/// `libS3.so` both define `f1@@V1` from `V1 { global: *; };`): the
/// reference binds to the first library defining the name, which makes the
/// `--as-needed` `libS1.so` needed; GNU ld needs both libraries and the
/// program prints `f1 S1`, with `gcc -flto` and `clang -flto`. bald does the
/// same for a native `mm.o`, and for IR when `-lS3` is `--as-needed` too.
/// (Where only the first library is versioned, or the two use different
/// version names, GNU ld binds the IR reference to the later library, and
/// bald matches that.)
///
/// With the IR reference and identically versioned libraries bald drops
/// `libS1.so` and binds `f1` to `libS3.so`: the program prints `f1 S3`.
///
/// Likely: the plugin-time `--as-needed` demand (crates/bald-link-lto-plugin
/// runtime.rs with crates/bald-resolve-extract-demand `demanded`) applies the
/// "later unversioned library wins over a versioned `--as-needed` one" case
/// without comparing the later definition's version.
#[test]
fn gnu_lto_reference_binds_to_an_as_needed_library_sharing_the_later_librarys_version() {
    let Some(case) = Case::new() else { return };
    case.write("d1.c", "#include <stdio.h>\nvoid f1(void) { puts(\"f1 S1\"); }\n");
    case.write("d3.c", "#include <stdio.h>\nvoid f1(void) { puts(\"f1 S3\"); }\n");
    case.write("s.map", "V1 { global: *; };\n");
    case.write("mm.c", "extern void f1(void);\nint main(void) { f1(); return 0; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d1.c", "-o", "libS1.so", "-Wl,--version-script=s.map"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d3.c", "-o", "libS3.so", "-Wl,--version-script=s.map"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("mm_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "mm.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("as_needed_first_{driver}"),
            &["-O1", "-pie", "-flto", &ir, "-Wl,--as-needed", "-lS1", "-Wl,--no-as-needed", "-lS3"],
            "f1 S1\n",
            "f1 must bind to the first library defining f1@@V1, the --as-needed libS1.so",
        ));
    }
    assert_clean(&failures);
}

/// Severity: wrong-output (an extra DT_NEEDED: the loader maps a library
/// nothing uses, and packaging tools record a dependency GNU ld does not).
/// Input: compiler-generated (a versioned shared library whose compat
/// definitions use `.symver f1_v1, f1@V1` / `.symver f1_v2, f1@@V2` and a
/// version script, built with one `-flto` unit and Ubuntu's default
/// `--as-needed`; `cvz39.py` x86-64 LTO seed 1275, reduced).
///
/// Rule (GNU ld 2.44): `gcc -flto -shared -Wl,--version-script=lib.map e.o
/// op.o -lD2 -Wl,--as-needed -lD3` with IR `e.o` calling `dfn2`, native
/// `op.o` defining `f1@V1` and the default `f1@@V2`, `libD2.so` calling
/// `f1`, and `libD3.so` also defining `f1`. The output's own default
/// version answers `libD2.so`'s reference, so nothing needs `libD3.so`:
/// GNU ld's DT_NEEDED is `libD2.so` only, with `gcc -flto` and `clang
/// -flto`. bald does the same without an IR input, and when `op.o` defines
/// a plain `f1` instead.
///
/// With the IR input bald also records `libD3.so` in DT_NEEDED: the
/// plugin-time `--as-needed` demand does not count a `.symver` default
/// version definition (`f1@@V2`) as defining `f1`.
///
/// Likely: crates/bald-link-lto-plugin runtime.rs with
/// crates/bald-resolve-extract-demand (`demanded`) / crates/bald-resolve-symver
/// (the default-version twin of a native definition is not in the demand
/// scan's defined set).
#[test]
fn gnu_lto_symver_default_definition_keeps_an_as_needed_library_unneeded() {
    let Some(case) = Case::new() else { return };
    case.write(
        "op.c",
        "#include <stdio.h>\nvoid f1_v1(void) { puts(\"f1 v1\"); }\n__asm__(\".symver f1_v1, f1@V1\");\n\
         void f1_v2(void) { puts(\"f1 v2\"); }\n__asm__(\".symver f1_v2, f1@@V2\");\n",
    );
    case.write("d2.c", "extern void f1(void);\nvoid dfn2(void) { f1(); }\n");
    case.write("d3.c", "#include <stdio.h>\nvoid f1(void) { puts(\"f1 D3\"); }\n");
    case.write("e.c", "void dfn2(void);\nvoid entry(void) { dfn2(); }\n");
    case.write("lib.map", "V1 { global: f1; }; V2 { global: entry; } V1;\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d2.c", "-o", "libD2.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d3.c", "-o", "libD3.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-c", "op.c"]);
    let needed = |linker: &str, driver: &str, ir: &str| -> String {
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        let out = format!("out_{linker}_{driver}.so");
        let link = command
            .arg(format!("-B{}/{linker}/", case.dir.display()))
            .args(["-O1", "-flto", "-shared", "-L.", "-Wl,--version-script=lib.map", ir, "op.o", "-lD2"])
            .args(["-Wl,--as-needed", "-lD3", "-o", &out])
            .current_dir(&case.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let bytes = std::fs::read(case.dir.join(&out)).unwrap();
        ["libD2.so", "libD3.so"]
            .iter()
            .filter(|lib| bytes.windows(lib.len() + 1).any(|w| &w[..lib.len()] == lib.as_bytes() && w[lib.len()] == 0))
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("e_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIC", "-c", "e.c", "-o", &ir]);
        if Path::new(GNU_LD).is_file() {
            assert_eq!(needed("gnu", driver, &ir), "libD2.so", "GNU ld 2.44 reference changed ({driver})");
        }
        let bald = needed("bald", driver, &ir);
        if bald != "libD2.so" {
            failures.push(format!("{driver}: only libD2.so must be needed, bald's output names {bald:?}"));
        }
    }
    assert_clean(&failures);
}

/// Severity: runtime (a library GNU ld keeps is dropped: its weakly
/// referenced function stays null). Input: compiler-generated (an object
/// whose default-version definition comes from `.symver h0_v2, h0@@V2`,
/// linked with a version script after an `--as-needed` library, as Ubuntu's
/// default `--as-needed` does for any `-l` before the object; `cvz39.py`
/// x86-64 seed 494, reduced).
///
/// Rule (GNU ld 2.44): `gcc -pie -Wl,--version-script=out.map m.o
/// -Wl,--as-needed -lD3 -Wl,--no-as-needed o4.o` with `m.o` calling `h0`
/// and weakly referencing `dfn3`, `libD3.so` defining both, and `o4.o`
/// defining `h0@V1` and the default `h0@@V2`. `h0` is still undefined when
/// `libD3.so` is read, so the library is needed; `o4.o`'s later definition
/// then wins the binding. GNU ld prints `h0 e4 v2` and `in D3`. With a
/// plain `h0` in `o4.o` bald does the same; a `-shared` output (`e.o
/// -lD3 o4.o` with a version script) shows the same missing DT_NEEDED.
///
/// bald leaves `libD3.so` out of DT_NEEDED (`h0 e4 v2`, `d3 absent`): the
/// `.symver` default-version definition is treated as defining `h0`
/// before the library was read. (The native-demand counterpart of
/// `gnu_lto_symver_default_definition_keeps_an_as_needed_library_unneeded`,
/// which is IR-only and goes the other way.)
///
/// Likely: crates/bald-resolve-symver (the default-version twin of a
/// definition) as seen by the `--as-needed` chronology in
/// crates/bald-resolve-dso-types / crates/bald-resolve-load-order.
#[test]
fn gnu_as_needed_library_read_before_a_symver_default_definition_stays_needed() {
    let Some(case) = Case::new() else { return };
    case.write(
        "d3.c",
        "#include <stdio.h>\nvoid h0(void) { puts(\"h0 D3\"); }\nvoid dfn3(void) { puts(\"in D3\"); }\n",
    );
    case.write(
        "o4.c",
        "#include <stdio.h>\nvoid h0_v1(void) { puts(\"h0 e4 v1\"); }\n__asm__(\".symver h0_v1, h0@V1\");\n\
         void h0_v2(void) { puts(\"h0 e4 v2\"); }\n__asm__(\".symver h0_v2, h0@@V2\");\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nextern void h0(void);\nextern void dfn3(void) __attribute__((weak));\n\
         int main(void) { h0(); if (dfn3) dfn3(); else puts(\"d3 absent\"); return 0; }\n",
    );
    case.write("out.map", "V1 { global: f0; }; V2 { global: *; } V1;\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d3.c", "-o", "libD3.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c", "o4.c"]);
    let failures = [case.check(
        "gcc",
        "symver_after_as_needed",
        &["-pie", "-Wl,--version-script=out.map", "m.o", "-Wl,--as-needed", "-lD3", "-Wl,--no-as-needed", "o4.o"],
        "h0 e4 v2\nin D3\n",
        "libD3.so answered h0 before o4.o was read, so it must stay needed",
    )];
    assert_clean(&failures);
}
