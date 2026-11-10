#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-38 GNU-personality resolution audit: COMMON / weak / shared /
//! `--as-needed` / archive / GCC IR and LLVMgold orderings after 330228ec7,
//! 51e6e0bdf and 98e117083, found by the round-38 `cvz38.py` fuzzer (two
//! `-fcommon` data names spread over objects, multi-member archives, IR
//! objects and shared libraries, each unit with a constructor) and by
//! re-running the round-35..37 seeds, then reduced by hand.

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
    /// A scratch directory; `None` (test skipped) when `gcc -flto` (and, for
    /// `clang`, clang with the LLVM gold plugin) cannot be used here.
    fn new(clang: bool) -> Option<Self> {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
        let mut ok = works("ar", &["--version"])
            && Command::new("gcc")
                .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
                .current_dir(&dir)
                .output()
                .is_ok_and(|out| out.status.success());
        if clang {
            ok &= Command::new("clang")
                .args(["-flto", "-c", "probe.c", "-o", "probe_ir.o"])
                .current_dir(&dir)
                .output()
                .is_ok_and(|out| out.status.success())
                && Command::new("clang")
                    .arg("-print-file-name=LLVMgold.so")
                    .output()
                    .is_ok_and(|out| Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_file());
        }
        if !ok {
            eprintln!("skipping: gcc -flto, clang LLVMgold or ar unavailable");
            return None;
        }
        for (name, linker) in [("bald", bald_executable()), ("gnu", PathBuf::from(GNU_LD))] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Some(Self { _tmp: tmp, dir })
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
    /// still gives `expected`.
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

/// Severity: runtime (static constructors run in a different order).
/// Input: compiler-generated (`-fcommon` tentative definitions in a native
/// program and in `gcc -flto` static-library members with constructors;
/// `cvz38.py` x86-64 LTO seed 3, reduced).
///
/// Rule (GNU ld 2.44): a GCC IR archive member that is loaded only because
/// GNU looks inside it for a definition of a name that is currently COMMON
/// (the COMMON probe of audit29_common) is claimed at that point in the
/// link, in command-line chronology, and is not a "claimed file" when GNU
/// chooses where to insert the LTO output (`find_replacements_insert_point`
/// only sees files loaded for ordinary demand).
/// (1) `gcc -flto m.o libb.a x.o` (native `m.o` with the COMMON `va` and
/// `ctor m`, IR `libb.a(b.o)` with another COMMON `va`, `g2` and `ctor b`,
/// native `x.o` with `ctor x`): GNU ld inserts the LTO output after `x.o`
/// and prints `ctor m, ctor x, ctor b`. (2) `gcc -flto mi.o liba.a libb.a`
/// (IR `mi.o` with `ctor m` referencing `va`, native `liba.a(a.o)` with the
/// COMMON `va` and `ctor a`): GNU ld claims `mi.o` first and the probed
/// member second (resolution file order), and the program prints `ctor b,
/// ctor m, ctor a`, the same order as for a member claimed for an ordinary
/// reference.
///
/// bald inserts the LTO output at the probed member's archive in (1)
/// (`ctor m, ctor b, ctor x`) and claims the probed member before `mi.o` in
/// (2) (`ctor m, ctor b, ctor a`).
///
/// Likely: crates/bald-link-lto-select/src/probes.rs (probed members) with
/// the claim order of crates/bald-link-lto/src/lib.rs
/// (`bald_link_lto_generated::index_order::inputs`) and the GNU insertion
/// point (crates/bald-lto-symbols order / `claimed_member`).
#[test]
fn gnu_gcc_lto_common_probe_member_keeps_gnu_claim_and_insertion_order() {
    let Some(case) = Case::new(false) else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nlong va[2];\nlong g2(void) __attribute__((weak));\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor m\"); }\n\
         int main(void) { printf(\"%ld %ld\\n\", va[0], g2 ? g2() : -1L); return 0; }\n",
    );
    case.write(
        "mi.c",
        "#include <stdio.h>\nextern long va[];\nlong g2(void) __attribute__((weak));\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor m\"); }\n\
         int main(void) { printf(\"%ld %ld\\n\", va[0], g2 ? g2() : -1L); return 0; }\n",
    );
    case.write(
        "a.c",
        "#include <stdio.h>\nlong va[2];\nlong g0(void) { return 1; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor a\"); }\n",
    );
    case.write(
        "b.c",
        "#include <stdio.h>\nlong va[1];\nlong g2(void) { return 2; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor b\"); }\n",
    );
    case.write("x.c", "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"ctor x\"); }\n");
    case.run("gcc", &["-O1", "-fcommon", "-c", "m.c", "a.c", "x.c"]);
    case.run("gcc", &["-O1", "-fcommon", "-flto", "-c", "mi.c", "b.c"]);
    case.run("ar", &["rcs", "liba.a", "a.o"]);
    case.run("ar", &["rcs", "libb.a", "b.o"]);
    assert_clean(&[
        case.check(
            "gcc",
            "insertion",
            &["-flto", "m.o", "libb.a", "x.o"],
            "ctor m\nctor x\nctor b\n0 2\n",
            "the probed member does not choose the LTO insertion point",
        ),
        case.check(
            "gcc",
            "claim_order",
            &["-flto", "mi.o", "liba.a", "libb.a"],
            "ctor b\nctor m\nctor a\n0 2\n",
            "the probed member is claimed after mi.o",
        ),
    ]);
}

/// Severity: runtime (a static constructor of a linked library member never
/// runs). Input: compiler-generated (`-fcommon` C, a static library built
/// with `clang -flto`, linked with `clang -fuse-ld=bfd` through LLVMgold;
/// `cvz38.py` x86-64 LTO seeds 124, 180, 199, 208, 288, reduced).
///
/// Rule (GNU ld 2.44 with LLVMgold): GNU looks inside an IR archive member
/// for a definition of a name that is currently COMMON and claims it
/// through the plugin while doing so, whichever plugin owns it. `main.o`
/// has the COMMON `va`; `libb.a(b.o)` (clang `-flto`) has another COMMON
/// (or a weak definition of) `va`, a function `g2` and a constructor. LLVM
/// keeps the member's `llvm.global_ctors` entry although `g2` and `va` do
/// not prevail, so GNU ld prints `ctor m, ctor x, ctor b` and `0 -1` (the
/// weak `g2` stays null). For a GCC `-flto` member bald agrees that the
/// probe contributes its constructor (audit29_common).
///
/// bald never probes LLVM bitcode (53cefd694 "Keep LLVM COMMON probes from
/// loading optional archive definitions"): the member is not given to
/// LLVMgold at all and `ctor b` is missing (`ctor m, ctor x`).
///
/// Likely: crates/bald-link-lto-select/src/probes.rs (`!is_bitcode`), with
/// the probed member's definitions answered as non-prevailing.
#[test]
fn gnu_clang_lto_common_probe_member_contributes_its_constructor() {
    let Some(case) = Case::new(true) else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nlong va[2];\nlong g2(void) __attribute__((weak));\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor m\"); }\n\
         int main(void) { printf(\"%ld %ld\\n\", va[0], g2 ? g2() : -1L); return 0; }\n",
    );
    case.write(
        "b.c",
        "#include <stdio.h>\nlong va[1];\nlong g2(void) { return 2; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor b\"); }\n",
    );
    case.write(
        "w.c",
        "#include <stdio.h>\n__attribute__((weak)) long va[1] = {7};\nlong g2(void) { return 2; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor b\"); }\n",
    );
    case.write("x.c", "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"ctor x\"); }\n");
    case.run("clang", &["-O1", "-fcommon", "-c", "m.c", "x.c"]);
    case.run("clang", &["-O1", "-fcommon", "-flto", "-c", "b.c", "w.c"]);
    case.run("ar", &["rcs", "libb.a", "b.o"]);
    case.run("ar", &["rcs", "libw.a", "w.o"]);
    assert_clean(&[
        case.check(
            "clang",
            "common",
            &["-flto", "m.o", "libb.a", "x.o"],
            "ctor m\nctor x\nctor b\n0 -1\n",
            "the probed bitcode COMMON member keeps its constructor",
        ),
        case.check(
            "clang",
            "weak",
            &["-flto", "m.o", "libw.a", "x.o"],
            "ctor m\nctor x\nctor b\n0 -1\n",
            "the probed bitcode weak member keeps its constructor",
        ),
    ]);
}

/// Severity: runtime (one variable, two addresses: the program writes its
/// own copy while the shared library reads another; `.dynsym` carries a
/// `GLOBAL HIDDEN` definition). Input: compiler-generated (`-fcommon`
/// tentative definitions in `gcc -flto` objects, one in a static library
/// compiled with hidden visibility, e.g. under `-fvisibility=hidden` or
/// `#pragma GCC visibility push(hidden)`; found by re-running round-37
/// `cvz36.py` riscv64 LTO seed 30073 (with its `-u` option), reduced;
/// x86-64 behaves the same).
///
/// Rule (GNU ld 2.44): a member GNU claims only while probing an IR archive
/// for a definition of a COMMON name does not add its symbols to the link's
/// symbol table, so its hidden COMMON does not make the merged symbol
/// hidden. `gcc -flto -pie c_ir.o libh.a m.o -ld` (`c_ir.o`: IR COMMON
/// `var1`; `libh.a(h.o)`: IR `__attribute__((visibility("hidden"))) int
/// var1[1];` and `gh`; native `m.o` sets `var1[0] = 5` and prints
/// `var1[0]`, `dfn()` and `gh()`; `libd.so` defines `var1 = {102}` and
/// `dfn` returning it): GNU ld answers `RESOLVED_DYN` for both IR COMMONs,
/// exports a default-visibility `var1` (copy) that `libd.so` binds to, and
/// prints `5 5 5`.
///
/// bald gives the program's `var1` the probed member's hidden visibility
/// (`.dynsym`: `var1 OBJECT GLOBAL HIDDEN`), so `libd.so` keeps its own
/// `var1` and the program prints `5 102 5`.
///
/// Likely: crates/bald-lto-resolution/src/lib.rs (`Resolutions::visibility`
/// merges probed files' visibility; only the dynamic-COMMON check skips
/// `file.probed`) / crates/bald-lto-symbols.
#[test]
fn gnu_gcc_lto_probed_hidden_common_does_not_hide_the_program_symbol() {
    let Some(case) = Case::new(false) else { return };
    case.write("d.c", "int var1[1] = {102};\nint dfn(void) { return var1[0]; }\n");
    case.write("c.c", "int var1[1];\n");
    case.write("h.c", "__attribute__((visibility(\"hidden\"))) int var1[1];\nint gh(void) { return var1[0]; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint dfn(void);\nint gh(void) __attribute__((weak));\n\
         int main(void) { var1[0] = 5; printf(\"%d %d %d\\n\", var1[0], dfn(), gh ? gh() : -1); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c.c", "-o", "c_ir.o"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "h.c"]);
    case.run("ar", &["rcs", "libh.a", "h.o"]);
    assert_clean(&[case.check(
        "gcc",
        "probe",
        &["-flto", "-pie", "-Wl,--no-as-needed", "c_ir.o", "libh.a", "m.o", "-ld"],
        "5 5 5\n",
        "the probed member's hidden COMMON must not hide var1 from libd.so",
    )]);
}

/// Severity: rejection (bald refuses a link GNU ld accepts), and runtime (a
/// constructor of an archive member GNU ld never loads runs). Input:
/// compiler-generated (`-fcommon` C with a variable a shared library also
/// defines, and a `gcc -flto` static library member with a tentative or
/// weak definition of it; `cvz38.py` x86-64 LTO seeds 138 and 131,
/// reduced).
///
/// Rule (GNU ld 2.44): GNU looks inside an archive member for a COMMON
/// upgrade (and so probe-claims a GCC IR member) only while the name is
/// still COMMON. Once a shared library's definition has taken the name -
/// before the COMMON (`-ld c.o`) or displacing it afterwards (`c.o -ld`) -
/// the IR member is not looked at, not claimed and contributes nothing:
/// (1) `gcc -flto -ld c.o libh.a m.o` prints `5 -1` (no `ctor h`; the weak
/// `gh` stays null); (2) `gcc -flto c.o -ld libp.a m2.o`, where `p.o` has a
/// weak `var1` and a function `gp` calling `missing_elsewhere`, which no
/// input defines, links and prints `102 -1`. Without `libd.so` GNU ld
/// probes the members (and then itself reports `missing_elsewhere`).
///
/// bald probes the members anyway: (1) prints `ctor h` and `5 5`; (2) is
/// refused, "undefined symbol: missing_elsewhere (strong reference from
/// claimed IR)". The same holds when a `--start-group` revisits the archive
/// after the library (seed 131).
///
/// Likely: crates/bald-link-lto-select/src/probes.rs (`members`: the
/// COMMON map ignores `RawInput::Dso` definitions).
#[test]
fn gnu_gcc_lto_shared_definition_ends_the_common_archive_probe() {
    let Some(case) = Case::new(false) else { return };
    case.write("d.c", "int var1[1] = {102};\nint dfn(void) { return var1[0]; }\n");
    case.write("c.c", "int var1[1];\n");
    case.write(
        "h.c",
        "#include <stdio.h>\nint var1[1];\nint gh(void) { return var1[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor h\"); }\n",
    );
    case.write(
        "p.c",
        "extern int missing_elsewhere(void);\n__attribute__((weak)) int var1[1] = {9};\n\
         int gp(void) { return missing_elsewhere(); }\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint gh(void) __attribute__((weak));\n\
         int main(void) { var1[0] = 5; printf(\"%d %d\\n\", var1[0], gh ? gh() : -1); return 0; }\n",
    );
    case.write(
        "m2.c",
        "#include <stdio.h>\nextern int var1[];\nint gp(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], gp ? gp() : -1); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fcommon", "-c", "c.c", "m.c", "m2.c"]);
    case.run("gcc", &["-O1", "-fcommon", "-flto", "-c", "h.c", "p.c"]);
    case.run("ar", &["rcs", "libh.a", "h.o"]);
    case.run("ar", &["rcs", "libp.a", "p.o"]);
    assert_clean(&[
        case.check(
            "gcc",
            "library_first",
            &["-flto", "-Wl,--no-as-needed", "-ld", "c.o", "libh.a", "m.o"],
            "5 -1\n",
            "libh.a(h.o) must not be probed after libd.so defined var1",
        ),
        case.check(
            "gcc",
            "library_displaces",
            &["-flto", "-Wl,--no-as-needed", "c.o", "-ld", "libp.a", "m2.o"],
            "102 -1\n",
            "libp.a(p.o) must not be probed after libd.so displaced the COMMON",
        ),
    ]);
}

/// Severity: runtime (the program reads the zeroed COMMON instead of the
/// archive's initialized definition; on aarch64 bald refuses the link).
/// Input: compiler-generated (`-fcommon` C, a shared library defining the
/// same variable, a `#pragma GCC visibility push(hidden)`-style hidden
/// declaration and a static library with a weak default; `cvz38.py` x86-64
/// native seeds 2157 and 2199, reduced). Incomplete repair of
/// audit35_gnures::gnu_hidden_reference_after_a_shared_override_of_a_common_extracts_a_weak_archive_definition:
/// that test links with `--no-as-needed`; the distribution default
/// `--as-needed` (Ubuntu's gcc passes it) still fails.
///
/// Rule (GNU ld 2.44, x86-64, aarch64 and riscv64): `c.o`'s COMMON `var1`
/// is overridden by `libL.so`'s `var1 = 102` (which makes the
/// `--as-needed` library needed), a later hidden declaration (`mh.o`)
/// cannot bind to the shared definition, so the name is undefined again and
/// `libw.a(w.o)`'s `__attribute__((weak)) int var1 = 200;` is extracted:
/// `gcc -pie -Wl,--as-needed c.o -lL mh.o libw.a` prints `var1=200`, the
/// same as with `--no-as-needed`.
///
/// bald prints `var1=0` (x86-64 and riscv64; aarch64: "R_AARCH64_ADR_PREL_PG_HI21
/// against `var1` cannot bind to an undefined symbol"). With
/// `--no-as-needed` it agrees with GNU ld. A COMMON-only member
/// (`int var1;`) is not extracted either (seed 2199).
///
/// Likely: the `--as-needed` path of the COMMON/shared archive decision
/// (crates/bald-resolve-extract-shadows/src/commons.rs with
/// crates/bald-dso-selection-policy `collect_nonpositional_common` /
/// crates/bald-layout-dyn-select/src/selection.rs from 51e6e0bdf): the
/// as-needed library's override is not replayed before the hidden reference
/// reopens the name.
#[test]
fn gnu_as_needed_shared_override_then_hidden_reference_extracts_a_weak_archive_definition() {
    let Some(case) = Case::new(false) else { return };
    case.write("c.c", "int var1;\n");
    case.write("lib.c", "int var1 = 102;\n");
    case.write("w.c", "__attribute__((weak)) int var1 = 200;\n");
    case.write(
        "mh.c",
        "#include <stdio.h>\nextern int var1 __attribute__((visibility(\"hidden\")));\n\
         int main(void) { printf(\"var1=%d\\n\", var1); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fcommon", "-fPIC", "-c", "c.c", "w.c", "lib.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "mh.c"]);
    case.run("gcc", &["-shared", "lib.o", "-o", "libL.so"]);
    case.run("ar", &["rcs", "libw.a", "w.o"]);
    assert_clean(&[case.check(
        "gcc",
        "as_needed",
        &["-pie", "-Wl,--as-needed", "c.o", "-lL", "mh.o", "libw.a"],
        "var1=200\n",
        "libw.a's weak definition must be extracted with --as-needed",
    )]);
}

/// Severity: runtime (the program reads the zeroed COMMON instead of the
/// shared library's initialized variable). Input: compiler-generated
/// (`-fcommon` C in a `gcc -flto` static library inside `--start-group`, as
/// circular-dependency builds use, and a shared library with a weak
/// default; `cvz38.py` x86-64 LTO seed 296, reduced).
///
/// Rule (GNU ld 2.44): `gcc -flto -Wl,--start-group libv.a -ld m.o
/// -Wl,--end-group`. Nothing needs `libv.a` on its first read; `libd.so`
/// then defines `vb` weakly (`__attribute__((weak)) long vb[1] = {161};`),
/// `m.o` references `va` and `vb`, and the group's second pass extracts the
/// IR member `c.o` (COMMONs `va` and `vb`) for `va`. Its COMMON `vb` comes
/// after the weak shared definition, which (as in the native link) keeps
/// supplying the copy-relocated variable: GNU ld prints `0 161`. The same
/// member compiled natively, or the IR archive placed after `m.o` without a
/// group, gives `0 161` in bald too.
///
/// bald prints `0 0`: the IR member's COMMON is ordered at the archive's
/// first read, before the library, rather than at its extraction on the
/// group's rescan.
///
/// Likely: crates/bald-lto-common-order / crates/bald-resolve-dso-commons
/// (IR COMMON chronology for a group-rescan extraction) or
/// crates/bald-lto-rescan/src/pre_codegen.rs (330228ec7).
#[test]
fn gnu_gcc_lto_group_rescan_common_follows_an_earlier_weak_shared_definition() {
    let Some(case) = Case::new(false) else { return };
    case.write("d.c", "__attribute__((weak)) long vb[1] = {161};\nlong dget(void) { return vb[0]; }\n");
    case.write("c.c", "long va[1];\nlong vb[1];\nlong g0(void) { return va[0] + vb[0]; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long va[];\nextern long vb[];\n\
         int main(void) { printf(\"%ld %ld\\n\", va[0], vb[0]); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c.c"]);
    case.run("ar", &["rcs", "libv.a", "c.o"]);
    assert_clean(&[case.check(
        "gcc",
        "group",
        &["-flto", "-pie", "-Wl,--no-as-needed", "-Wl,--start-group", "libv.a", "-ld", "m.o", "-Wl,--end-group"],
        "0 161\n",
        "the group-rescan IR COMMON must not displace the earlier weak shared definition",
    )]);
}
