#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 35, GNURES: GNU-personality symbol resolution around COMMON
//! symbols, shared definitions, weak definitions and visibility, compared
//! with GNU ld 2.44 (x86-64, aarch64 and riscv64 under qemu). Found by a
//! random order/visibility fuzzer (`cvz.py`) built around the COMMON
//! visibility repair 811efc94e. Tests print "skipping: <reason>" when a
//! compiler, qemu or sysroot is missing, and then prove nothing.
//!
//! `BALD_A35_GNURES_REFERENCE=1` links with GNU ld 2.44 from
//! /opt/bald-test instead of bald, to check the expected outputs.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

struct Target {
    cc: &'static str,
    run: &'static [&'static str],
    reference: &'static str,
}

const X86_64: Target = Target { cc: "gcc", run: &[], reference: "/opt/bald-test/binutils-2.44/bin/ld" };
const AARCH64: Target = Target {
    cc: "aarch64-linux-gnu-gcc",
    run: &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
    reference: "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
};
const RISCV64: Target = Target {
    cc: "riscv64-linux-gnu-gcc",
    run: &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
    reference: "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
};

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    target: &'static Target,
    sysroot: Option<PathBuf>,
}

fn works(program: &str, arg: &str) -> bool {
    Command::new(program).arg(arg).output().is_ok_and(|out| out.status.success())
}

impl Case {
    fn new(target: &'static Target) -> Option<Self> {
        if !works(target.cc, "--version") {
            eprintln!("skipping: {} not found", target.cc);
            return None;
        }
        let sysroot = target.run.get(2).map(|root| {
            let variable = if target.cc == AARCH64.cc { "BALD_A34_SYSROOT_AARCH64" } else { "BALD_A34_RISCV_SYSROOT" };
            std::env::var_os(variable).map_or_else(|| PathBuf::from(root), PathBuf::from)
        });
        if let Some(qemu) = target.run.first() {
            if !works(qemu, "--version") {
                eprintln!("skipping: {qemu} not found");
                return None;
            }
            if !sysroot.as_ref().unwrap().is_dir() {
                eprintln!("skipping: no sysroot {}", sysroot.as_ref().unwrap().display());
                return None;
            }
        }
        let linker = if std::env::var_os("BALD_A35_GNURES_REFERENCE").is_some() {
            let variable = match target.cc {
                "gcc" => "BALD_REFERENCE_GNU_LD",
                "aarch64-linux-gnu-gcc" => "BALD_A35_GNU_LD_AARCH64",
                _ => "BALD_A35_GNU_LD_RISCV64",
            };
            let reference = std::env::var_os(variable).map_or_else(|| PathBuf::from(target.reference), PathBuf::from);
            if !reference.is_file() {
                eprintln!("skipping: {} not found", reference.display());
                return None;
            }
            reference
        } else {
            bald_executable()
        };
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir(dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(linker, dir.join("bin/ld")).unwrap();
        Some(Self { _tmp: tmp, dir, target, sysroot })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn cc(&self, args: &[&str]) {
        let out = Command::new(self.target.cc).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{} {args:?}: {}", self.target.cc, String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        let out = Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "ar: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link with `<cc> -B<dir>/bin/ -pie -L. -Wl,--no-as-needed <inputs>`
    /// through the linker under test and run the program.
    fn link_and_run(&self, out: &str, inputs: &[&str]) -> String {
        let mut command = Command::new(self.target.cc);
        command
            .arg(format!("-B{}/bin/", self.dir.display()))
            .args(["-pie", "-L.", "-Wl,--no-as-needed"])
            .args(inputs)
            .arg(format!("-Wl,-rpath,{}", self.dir.display()))
            .args(["-o", out])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0");
        let link = command.output().unwrap();
        assert!(link.status.success(), "link {out} {inputs:?}: {}", String::from_utf8_lossy(&link.stderr));
        let mut run = match self.target.run.split_first() {
            Some((qemu, _)) => {
                let mut run = Command::new(qemu);
                run.arg("-L").arg(self.sysroot.as_ref().unwrap()).arg(self.dir.join(out));
                run
            }
            None => Command::new(self.dir.join(out)),
        };
        let run = run.current_dir(&self.dir).output().unwrap();
        assert!(run.status.success(), "{out}: {}", String::from_utf8_lossy(&run.stderr));
        String::from_utf8_lossy(&run.stdout).into_owned()
    }
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py`
/// aarch64 seed 173).
///
/// Reference: GNU ld lets a shared library's weak initialized definition
/// (`__attribute__((weak)) int var1[2] = {150};` in `libdw.so`), read before
/// a regular `-fcommon` COMMON `var1[4]` (`c.o`), supply the variable only
/// when the program has a direct (copy-relocation) access to it. aarch64
/// and riscv64 PIE code compiled with `-fPIE` reaches `var1` through the
/// GOT, so GNU ld 2.44 keeps the COMMON and both programs below print
/// `0 0` on both targets (with `-fno-pie` objects, which do have copy sites,
/// it prints `150 150`, and bald agrees).
///
/// bald prints `150 150` on aarch64 and riscv64: it binds `var1` to the
/// shared weak definition. crates/bald-resolve-dso-commons/src/references.rs
/// `needs_copy` looks for real copy sites only on x86-64 ("Preserve the
/// existing policy on other targets") and answers `true` for every other
/// machine, so `replay.rs` keeps the shared definition there. On x86-64 the
/// same program with `-fPIC` objects (GOT only) prints `0 0` with both
/// linkers.
///
/// With a versioned weak library definition and `c.c` compiled `-flto`
/// (`cvz.py` aarch64 LTO seed 2041) GNU ld still links (`0 0`) and bald
/// refuses ("R_AARCH64_ADR_PREL_PG_HI21 against `var1` cannot bind to an
/// undefined symbol the loader may bind"); that variant is left out here
/// because GNU ld itself refuses it for an unversioned library.
/// The `wfz.py` aarch64 seed 39 (which matched GNU ld in round
/// 31) now diverges the same way, and so does riscv64 seed 39.
#[test]
fn gnu_weak_shared_definition_needs_a_copy_site_to_displace_a_later_common_on_aarch64_and_riscv64() {
    for target in [&AARCH64, &RISCV64] {
        let Some(case) = Case::new(target) else { continue };
        case.write("dw.c", "__attribute__((weak)) int var1[2] = {150};\n");
        case.write("c.c", "__attribute__((common)) int var1[4];\nint get(void) { return var1[0]; }\n");
        case.write(
            "m.c",
            "#include <stdio.h>\nextern int var1[];\nint get(void);\n\
             int main(void) { printf(\"%d %d\\n\", var1[0], get()); return 0; }\n",
        );
        case.cc(&["-O1", "-fPIC", "-shared", "dw.c", "-o", "libdw.so"]);
        case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c.c"]);
        let between = case.link_and_run("between", &["m.o", "-ldw", "c.o"]);
        let first = case.link_and_run("first", &["-ldw", "c.o", "m.o"]);
        assert_eq!(
            (between.as_str(), first.as_str()),
            ("0 0\n", "0 0\n"),
            "{}: GOT-only accesses must keep the COMMON (GNU ld 2.44: `0 0` both)",
            target.cc
        );
        case.cc(&["-O1", "-fno-pie", "-fcommon", "-c", "m.c", "c.c"]);
        let direct = case.link_and_run("direct", &["-no-pie", "m.o", "-ldw", "c.o"]);
        assert_eq!(direct, "150 150\n", "{}: direct access must retain the shared initializer", target.cc);
    }
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// and aarch64 seed 286; `#pragma GCC visibility push(hidden)` headers give
/// such declarations).
///
/// Reference: a `-fcommon` tentative definition `int var1;` (`c.o`) is
/// overridden by a shared library's definition `var1 = 102` (`libL.so`). A
/// later object that declares `var1` hidden or protected (`m.o`) cannot bind
/// to that shared definition, so GNU ld treats the name as undefined again,
/// and a following archive member with a weak definition (`libw.a`'s
/// `w.o`, `__attribute__((weak)) int var1 = 200;`) is extracted for it:
/// GNU ld 2.44 prints `var1=200` for each link below (without `libw.a` it
/// refuses: "hidden symbol `var1' isn't defined"). With `w.o` as a plain
/// object instead of an archive member, or with no COMMON at all, bald
/// agrees.
///
/// bald never extracts `w.o` (on riscv64 too; on aarch64 it then refuses
/// the link, "cannot bind to an undefined symbol"): it prints `var1=0` (the COMMON revived) for
/// the hidden declaration and `var1=102` (the shared definition, despite
/// the protected reference) for the protected one. The archive scan treats
/// the name as an already-defined COMMON; it does not see that the shared
/// override followed by the non-default-visibility reference reopens it
/// (crates/bald-resolve-extract-shadows/src/commons.rs and the GNU archive
/// seeds; the later replay in crates/bald-resolve-dso-commons/src/replay.rs
/// runs after archive membership is final and can only pick between the
/// COMMON and the library).
#[test]
fn gnu_hidden_reference_after_a_shared_override_of_a_common_extracts_a_weak_archive_definition() {
    let Some(case) = Case::new(&X86_64) else { return };
    case.write("c.c", "int var1;\n");
    case.write("lib.c", "int var1 = 102;\n");
    case.write("w.c", "__attribute__((weak)) int var1 = 200;\n");
    for (name, visibility) in [("mh.c", "hidden"), ("mp.c", "protected")] {
        case.write(
            name,
            &format!(
                "#include <stdio.h>\nextern int var1 __attribute__((visibility(\"{visibility}\")));\n\
                 int main(void) {{ printf(\"var1=%d\\n\", var1); return 0; }}\n"
            ),
        );
    }
    case.cc(&["-O1", "-fcommon", "-fPIC", "-c", "c.c", "w.c", "lib.c"]);
    case.cc(&["-O1", "-fPIE", "-c", "mh.c", "mp.c"]);
    case.cc(&["-shared", "lib.o", "-o", "libL.so"]);
    case.ar("libw.a", &["w.o"]);
    let hidden = case.link_and_run("hidden", &["c.o", "-lL", "mh.o", "libw.a"]);
    let protected = case.link_and_run("protected", &["c.o", "-lL", "mp.o", "libw.a"]);
    let library_first = case.link_and_run("library_first", &["-lL", "c.o", "mh.o", "libw.a"]);
    assert_eq!(
        (hidden.as_str(), protected.as_str(), library_first.as_str()),
        ("var1=200\n", "var1=200\n", "var1=200\n"),
        "libw.a's weak definition must be extracted (GNU ld 2.44: var1=200 for each)"
    );
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO seed 1011; GCC 13 `-flto` and clang 18 `-flto` with LLVMgold behave
/// the same).
///
/// Reference: GNU ld reads the IR object's weak definition `var1 = 200`
/// (`w_ir.o`) before `libd.so` defines `var1`, so the shared definition is
/// ignored (a regular definition already exists); the later `-fcommon`
/// COMMON in `c.o` then beats the weak definition. GNU ld 2.44 answers
/// `PREEMPTED_REG` for the IR weak definition and the program prints
/// `0 0 0` for a strong (`161`) and for a weak (`151`) library definition,
/// exactly as the same link with `w.c` compiled without `-flto` does (bald
/// agrees there).
///
/// bald prints `161 161 161` and `151 151 151`: the program reads the
/// library's value. The COMMON/shared replay
/// (crates/bald-resolve-dso-commons/src/replay.rs `bind`) builds its
/// events from the native inputs only, so the IR weak definition that came
/// before the library is missing from it: the library is seen to define
/// `var1` first, and on x86-64 it keeps the name over the later COMMON
/// (copy-site rule in `references.rs`).
#[test]
fn gnu_lto_ir_weak_definition_before_a_shared_definition_keeps_a_later_common() {
    let Some(case) = Case::new(&X86_64) else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint get_w(void); int get_c(void);\n\
         int main(void) { printf(\"%d %d %d\\n\", var1[0], get_w(), get_c()); return 0; }\n",
    );
    case.write("w.c", "__attribute__((weak)) int var1[1] = {200};\nint get_w(void) { return var1[0]; }\n");
    case.write("c.c", "__attribute__((common)) int var1[1];\nint get_c(void) { return var1[0]; }\n");
    case.write("d.c", "int var1[1] = {161};\n");
    case.write("dw.c", "__attribute__((weak)) int var1[1] = {151};\n");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIC", "-shared", "dw.c", "-o", "libdw.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c.c"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-flto", "-c", "w.c", "-o", "w_ir.o"]);
    let strong = case.link_and_run("strong", &["-flto", "m.o", "w_ir.o", "-ld", "c.o"]);
    let weak = case.link_and_run("weak", &["-flto", "m.o", "w_ir.o", "-ldw", "c.o"]);
    assert_eq!(
        (strong.as_str(), weak.as_str()),
        ("0 0 0\n", "0 0 0\n"),
        "c.o's COMMON must win over the library ignored for the IR weak definition (GNU ld 2.44: 0 0 0)"
    );
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO seed 1000).
///
/// Reference: `c.o` has a `-fcommon` COMMON `var1`, then `--as-needed`
/// `libw.so` defines `var1` weakly (`153`, plus `w_fn`) and `libs.so`
/// strongly (`174`). A weak shared definition does not displace a regular
/// COMMON, so GNU ld does not need `libw.so`; the strong one does, so
/// `var1` comes from `libs.so`. GNU ld 2.44 prints `174 -1` (`w_fn` stays
/// null, `libw.so` is not in `DT_NEEDED`) with or without an IR object in
/// the link, and bald does the same without one.
///
/// With an unrelated GCC `-flto` object (`u_ir.o`) on the line, bald keeps
/// `libw.so`, binds `var1` to its weak definition and prints `153 3`. The
/// plugin-time `--as-needed` demand (crates/bald-link-lto-plugin
/// runtime.rs with crates/bald-resolve-extract-demand `demanded`) counts
/// `m.o`'s reference as unsatisfied by the earlier COMMON once a later
/// library displaces that COMMON, and picks the first library defining the
/// name. (Not A34-GCCLTORES-02: there the COMMON comes after the library or
/// is hidden; here it comes first, is visible, and the kept library's
/// definition is weak.)
#[test]
fn gnu_lto_as_needed_weak_shared_definition_after_a_common_is_not_needed() {
    let Some(case) = Case::new(&X86_64) else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint w_fn(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], w_fn ? w_fn() : -1); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) int var1[1];\n");
    case.write("w.c", "__attribute__((weak)) int var1[1] = {153};\nint w_fn(void) { return 3; }\n");
    case.write("s.c", "int var1[1] = {174};\n");
    case.write("u.c", "int unrelated(void) { return 1; }\n");
    case.cc(&["-O1", "-fPIC", "-shared", "w.c", "-o", "libw.so"]);
    case.cc(&["-O1", "-fPIC", "-shared", "s.c", "-o", "libs.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c.c"]);
    case.cc(&["-O1", "-fPIE", "-flto", "-c", "u.c", "-o", "u_ir.o"]);
    let out = case.link_and_run("prog", &["-flto", "c.o", "m.o", "-Wl,--as-needed", "-lw", "-ls", "u_ir.o"]);
    assert_eq!(out, "174 -1\n", "libw.so must not be needed (GNU ld 2.44: `174 -1`)");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO seed 1174; GCC 13 and clang 18 LLVMgold behave the same).
///
/// Reference: GNU ld scans `liba.a` at its position, before `m_ir.o`
/// (GCC `-flto`) references `foo`, so nothing is extracted from it; the
/// plugin's objects take `m_ir.o`'s place and GNU ld's rescan after code
/// generation starts there, so it never returns to `liba.a` either. `foo`
/// binds to `--as-needed` `libd.so`'s versioned definition `foo@@V1`:
/// GNU ld 2.44 prints `2`. (With `liba.a` after `libd.so`, GNU ld
/// extracts the member and prints `1`, and bald agrees; with an unversioned
/// `libd.so`, without `--as-needed`, or with a native `m.o`, both print
/// `2`.)
///
/// bald extracts `liba.a`'s `foo` backward and prints `1` (and drops
/// `libd.so`). The GNU rule that an IR reference to an `--as-needed`
/// library's versioned definition may still extract an archive member on
/// the rescan is applied to archives before the first claimed IR file
/// (likely crates/bald-resolve-extract-shadows `DsoShadows`, the
/// `lto_objects` / plugin version-alias handling).
#[test]
fn gnu_lto_rescan_does_not_extract_an_archive_before_the_ir_for_a_versioned_as_needed_definition() {
    let Some(case) = Case::new(&X86_64) else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write("a.c", "int foo(void) { return 1; }\n");
    case.write("d.c", "int foo(void) { return 2; }\n");
    case.write("v.map", "V1 { global: *; };\n");
    case.write("m.c", "#include <stdio.h>\nint foo(void);\nint main(void) { printf(\"%d\\n\", foo()); return 0; }\n");
    case.cc(&["-O1", "-fPIE", "-c", "a.c"]);
    case.ar("liba.a", &["a.o"]);
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-Wl,--version-script=v.map", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIE", "-flto", "-c", "m.c", "-o", "m_ir.o"]);
    let out = case.link_and_run("prog", &["-flto", "liba.a", "m_ir.o", "-Wl,--as-needed", "-ld"]);
    assert_eq!(out, "2\n", "foo must bind to libd.so's foo@@V1 (GNU ld 2.44: 2)");
    let after = case.link_and_run("after", &["-flto", "m_ir.o", "-Wl,--as-needed", "-ld", "liba.a"]);
    assert_eq!(after, "1\n", "an archive after the insertion point remains eligible for the plugin rescan");
    let retained = case.link_and_run("retained", &["-flto", "liba.a", "m_ir.o", "-ld"]);
    assert_eq!(retained, "2\n", "an unconditional shared provider must keep its original binding");
    case.cc(&["-O1", "-fPIE", "-c", "m.c", "-o", "m_native.o"]);
    let native = case.link_and_run("native", &["liba.a", "m_native.o", "-Wl,--as-needed", "-ld"]);
    assert_eq!(native, "2\n", "native references keep their ordinary archive frontier");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libplain.so"]);
    let plain = case.link_and_run("plain", &["-flto", "liba.a", "m_ir.o", "-Wl,--as-needed", "-lplain"]);
    assert_eq!(plain, "2\n", "unversioned conditional providers retain the ordinary IR reference");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO seeds 1599, 1866 and 1903; GCC 13 `-flto` and clang 18 LLVMgold
/// behave the same).
///
/// Reference: GNU ld applies COMMON, shared and weak definitions in input
/// order, IR symbols included, exactly as for the same link without LTO.
/// (1) `m.o c.o -ld w_ir.o`: `c.o`'s COMMON is overridden by `libd.so`'s
/// `var1 = 101`, and the IR weak definition `200` then replaces the shared
/// one: GNU ld 2.44 (and 2.42) answers `PREVAILING_DEF var1` and prints
/// `200 200 200`. (2) `w.o -ld c_ir.o m.o` and (3) `-ld w.o c_ir.o m.o`:
/// the native weak definition `200` keeps or takes the name from the
/// library, and the IR COMMON then beats the weak definition:
/// `PREVAILING_DEF var1`, `0 0 0`. bald agrees for each link with the IR
/// file compiled natively.
///
/// bald answers `PREEMPTED_REG var1` in (1), so the program reads the
/// library's `101`, and `RESOLVED_DYN var1` in (2) and (3), so the COMMON is
/// dropped and the program reads `200`: crates/bald-lto-resolution/src/lib.rs
/// `settle` ranks the IR definition against the strongest native or shared
/// one (common over weak, a displacing library over a COMMON) without the
/// order in which they arrived, which the native COMMON/shared replay
/// (crates/bald-resolve-dso-commons/src/replay.rs) does follow.
#[test]
fn gnu_lto_settles_ir_commons_and_weak_definitions_against_libraries_in_input_order() {
    let Some(case) = Case::new(&X86_64) else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint gw(void); int gc(void);\n\
         int main(void) { printf(\"%d %d %d\\n\", var1[0], gw(), gc()); return 0; }\n",
    );
    case.write("w.c", "__attribute__((weak)) int var1[1] = {200};\nint gw(void) { return var1[0]; }\n");
    case.write("c.c", "__attribute__((common)) int var1[1];\nint gc(void) { return var1[0]; }\n");
    case.write("d.c", "int var1[1] = {101};\n");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "w.c", "c.c"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-flto", "-c", "w.c", "-o", "w_ir.o"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c.c", "-o", "c_ir.o"]);
    let ir_weak = case.link_and_run("ir_weak", &["-flto", "m.o", "c.o", "-ld", "w_ir.o"]);
    let ir_common = case.link_and_run("ir_common", &["-flto", "w.o", "-ld", "c_ir.o", "m.o"]);
    let library_first = case.link_and_run("library_first", &["-flto", "-ld", "w.o", "c_ir.o", "m.o"]);
    assert_eq!(
        (ir_weak.as_str(), ir_common.as_str(), library_first.as_str()),
        ("200 200 200\n", "0 0 0\n", "0 0 0\n"),
        "IR definitions must take part in input order (GNU ld 2.44: 200, 0, 0)"
    );
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO seed 1640; GCC 13 and clang 18 LLVMgold behave the same).
///
/// Reference: an IR file's hidden reference to `var1` (`r_ir.o`) cannot
/// bind to `libd.so`'s definition, so when GNU ld reads `libw.a` the name
/// is still undefined and the member `w.o` (`__attribute__((weak)) int
/// var1[1] = {203};`) is extracted; the later object `w5.o` with another
/// weak definition (`205`) then changes nothing. GNU ld 2.44 (and 2.42)
/// prints `203 203` for an unversioned and for a versioned (`V1`)
/// `libd.so`, and so does bald when `r.c` is compiled natively or when
/// `w5.o` is left out.
///
/// bald does not extract `w.o` in the LTO link and prints `205 205`: the
/// archive decision for the IR file's hidden reference counts the later
/// native weak definition as already satisfying the name (the GNU-mode
/// plugin-time extraction, crates/bald-resolve-extract-shadows
/// `DsoShadows::regular` and the LTO rescan in crates/bald-link-lto-plugin).
#[test]
fn gnu_lto_ir_hidden_reference_extracts_an_archive_definition_before_a_later_weak_one() {
    let Some(case) = Case::new(&X86_64) else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write("r.c", "extern int var1[] __attribute__((visibility(\"hidden\")));\nint gr(void) { return var1[0]; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint gr(void);\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], gr()); return 0; }\n",
    );
    case.write("w.c", "__attribute__((weak)) int var1[1] = {203};\n");
    case.write("w5.c", "__attribute__((weak)) int var1[1] = {205};\n");
    case.write("d.c", "int var1[1] = {101};\n");
    case.write("v.map", "V1 { global: *; };\n");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-Wl,--version-script=v.map", "-o", "libdv.so"]);
    case.cc(&["-O1", "-fPIE", "-c", "m.c", "w.c", "w5.c"]);
    case.cc(&["-O1", "-fPIE", "-flto", "-c", "r.c", "-o", "r_ir.o"]);
    case.ar("libw.a", &["w.o"]);
    let plain = case.link_and_run("plain", &["-flto", "r_ir.o", "-ld", "libw.a", "w5.o", "m.o"]);
    let versioned = case.link_and_run("versioned", &["-flto", "r_ir.o", "-ldv", "libw.a", "w5.o", "m.o"]);
    assert_eq!(
        (plain.as_str(), versioned.as_str()),
        ("203 203\n", "203 203\n"),
        "libw.a's w.o must be extracted (GNU ld 2.44: 203 203 both)"
    );
}

/// Severity: runtime. Input: compiler-generated (found by `cvz.py` x86_64
/// LTO-mode seed 1800, reduced to a native link; `#pragma GCC visibility
/// push(hidden)` headers give such declarations).
///
/// Reference: GNU ld extracts an archive member with a real definition of a
/// name only while that name is undefined or COMMON. `c.o`'s COMMON `var1`
/// is overridden by `libL.so`'s `var1 = 102` before `libs.a` is read, so
/// GNU ld does not extract `libs.a`'s `s.o` (`int var1 = 302;`, plus `gs`);
/// the later object `w.o` with a hidden (or internal, or protected) weak
/// definition `var1 = 203` then replaces the shared definition. GNU ld 2.44
/// (and 2.42) prints `203 -1` (`gs` stays null) for each visibility. With no
/// later `w.o` both linkers print `102 -1`.
///
/// bald extracts `s.o` and prints `302 302`: the archive COMMON-upgrade
/// check treats `var1` as never displaceable by a shared definition because
/// some input declares it with non-default visibility, wherever that input
/// is (crates/bald-resolve-extract-shadows/src/commons.rs: `Commons::local`
/// is collected from every object up front and consulted in `blocks` and
/// `before`). The visibility repair 811efc94e made the COMMON/shared replay
/// positional, but not this archive decision.
#[test]
fn gnu_later_hidden_definition_does_not_let_an_archive_upgrade_a_common_a_library_displaced() {
    let Some(case) = Case::new(&X86_64) else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint gs(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], gs ? gs() : -1); return 0; }\n",
    );
    case.write("c.c", "int var1[1];\n");
    case.write("lib.c", "int var1[1] = {102};\n");
    case.write("s.c", "int var1[1] = {302};\nint gs(void) { return var1[0]; }\n");
    let mut objects = Vec::new();
    for visibility in ["hidden", "internal", "protected"] {
        let name = format!("w_{visibility}.c");
        case.write(&name, &format!("__attribute__((weak, visibility(\"{visibility}\"))) int var1[1] = {{203}};\n"));
        objects.push(format!("w_{visibility}.o"));
    }
    case.cc(&["-O1", "-fPIC", "-shared", "lib.c", "-o", "libL.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c.c", "s.c", "w_hidden.c", "w_internal.c", "w_protected.c"]);
    case.ar("libs.a", &["s.o"]);
    let outputs: Vec<String> = objects
        .iter()
        .map(|object| case.link_and_run(&format!("{object}.out"), &["m.o", "c.o", "-lL", "libs.a", object]))
        .collect();
    assert_eq!(
        outputs,
        ["203 -1\n", "203 -1\n", "203 -1\n"],
        "libs.a must not be extracted (GNU ld 2.44: `203 -1` for hidden, internal and protected)"
    );
}
