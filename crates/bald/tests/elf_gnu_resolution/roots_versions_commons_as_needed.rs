#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 36, GNURES: GNU-personality symbol resolution around `-u` roots,
//! versioned shared definitions, COMMON symbols and `--as-needed`
//! libraries in LTO links, compared with GNU ld 2.44 (x86-64). Found by a
//! random resolution fuzzer (`cvz36.py`, an extension of round 35's
//! `cvz.py` with TLS/function symbols, protected/versioned/IFUNC shared
//! definitions, `-shared` outputs, `-Bsymbolic`, dynamic lists, version
//! scripts and `-u` roots). Tests print "skipping: <reason>" when a
//! compiler or the GCC LTO plugin is missing, and then prove nothing.
//!
//! `BALD_A36_GNURES_REFERENCE=1` links with GNU ld 2.44 from
//! /opt/bald-test instead of bald, to check the expected outputs.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

const REFERENCE: &str = "/opt/bald-test/binutils-2.44/bin/ld";

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, arg: &str) -> bool {
    Command::new(program).arg(arg).output().is_ok_and(|out| out.status.success())
}

impl Case {
    fn new() -> Option<Self> {
        if !works("gcc", "--version") {
            eprintln!("skipping: gcc not found");
            return None;
        }
        let linker = if std::env::var_os("BALD_A36_GNURES_REFERENCE").is_some() {
            if !Path::new(REFERENCE).is_file() {
                eprintln!("skipping: {REFERENCE} not found");
                return None;
            }
            PathBuf::from(REFERENCE)
        } else {
            bald_executable()
        };
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir(dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(linker, dir.join("bin/ld")).unwrap();
        Some(Self { _tmp: tmp, dir })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn cc(&self, args: &[&str]) {
        let out = Command::new("gcc").args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, archive: &str, members: &[&str]) {
        let out = Command::new("ar").arg("rcs").arg(archive).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "ar: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link with `gcc -B<dir>/bin/ -pie -L. <inputs>` through the linker
    /// under test and run the program.
    fn link_and_run(&self, out: &str, inputs: &[&str]) -> String {
        let link = Command::new("gcc")
            .arg(format!("-B{}/bin/", self.dir.display()))
            .args(["-pie", "-L."])
            .args(inputs)
            .arg(format!("-Wl,-rpath,{}", self.dir.display()))
            .args(["-o", out])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(link.status.success(), "link {out} {inputs:?}: {}", String::from_utf8_lossy(&link.stderr));
        let run = Command::new(self.dir.join(out)).current_dir(&self.dir).output().unwrap();
        assert!(run.status.success(), "{out}: {}", String::from_utf8_lossy(&run.stderr));
        String::from_utf8_lossy(&run.stdout).into_owned()
    }

    /// Like `link_and_run`, but report the program's exit status instead of
    /// asserting success.
    fn link_and_run_status(&self, out: &str, inputs: &[&str]) -> (std::process::ExitStatus, String) {
        let link = Command::new("gcc")
            .arg(format!("-B{}/bin/", self.dir.display()))
            .args(["-pie", "-L."])
            .args(inputs)
            .arg(format!("-Wl,-rpath,{}", self.dir.display()))
            .args(["-o", out])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(link.status.success(), "link {out} {inputs:?}: {}", String::from_utf8_lossy(&link.stderr));
        let run = Command::new(self.dir.join(out)).current_dir(&self.dir).output().unwrap();
        (run.status, String::from_utf8_lossy(&run.stdout).into_owned())
    }
}

/// Severity: runtime. Input: compiler-generated (found by `cvz36.py`
/// x86_64 seed 8; the same shape is the usual way to interpose an
/// allocator: `gcc -Wl,-u,malloc libmymalloc.a main.o`, where the Ubuntu
/// gcc driver's default `--as-needed` covers the later libc).
///
/// Reference: a `-u pick` root is undefined from the start of the link, so
/// GNU ld extracts `libpa.a`'s `pa.o` (`pick` returns 1) when it scans
/// that archive; the later `--as-needed` `libpick.so` (`pick` returns 2)
/// is then not needed. GNU ld 2.44 prints `1` for the links below (and the
/// `malloc` interposer above prints its own banner). bald agrees with
/// `--no-as-needed`, without the later reference object `m.o`, or with the
/// library before the archive.
///
/// bald does not extract `pa.o` and binds `pick` to `libpick.so`: it prints
/// `2` (and links libc's `malloc` instead of the interposer); a
/// `--require-defined=pick` root and an `-e pick` entry root (in a
/// `-shared` link) are lost the same way, while `--defsym` works. The GNU
/// archive seeds record an `--as-needed` library's definition as a
/// "codegen shadow" that holds the member's extraction until the library's
/// demand is known (crates/bald-resolve-extract-seeds/src/lib.rs
/// `collect_dso_definitions`, crates/bald-resolve-extract-worklist/src/held.rs);
/// the later reference from `m.o` then makes the library look demanded and
/// the `-u` root's earlier claim on the archive member is lost.
#[test]
fn gnu_undefined_root_extracts_an_archive_member_a_later_as_needed_library_also_defines() {
    let Some(case) = Case::new() else { return };
    case.write("pa.c", "int pick(void) { return 1; }\n");
    case.write("pb.c", "int pick(void) { return 2; }\n");
    case.write("m.c", "#include <stdio.h>\nint pick(void);\nint main(void) { printf(\"%d\\n\", pick()); return 0; }\n");
    case.cc(&["-O1", "-fPIE", "-c", "pa.c", "m.c"]);
    case.ar("libpa.a", &["pa.o"]);
    case.cc(&["-O1", "-fPIC", "-shared", "pb.c", "-o", "libpick.so"]);
    let out = case.link_and_run("prog", &["-Wl,--as-needed", "-Wl,-u,pick", "libpa.a", "m.o", "-lpick"]);
    assert_eq!(out, "1\n", "-u pick must extract libpa.a's pa.o (GNU ld 2.44: 1)");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz36.py`
/// x86_64 seed 1229).
///
/// Reference: `m.o` references `var1`, then `libv.so` defines it as a
/// *versioned* weak definition (`__attribute__((weak)) int var1[1] = {102};`
/// linked with `V1 { global: *; };`, so `var1@@V1`), then `c.o` has a
/// `-fcommon` COMMON `int var1[1];`. GNU ld 2.44 keeps the COMMON: the
/// program prints `0`, for PIE and non-PIE alike (and on aarch64 and
/// riscv64 too). With the same library linked without the version script
/// (`libu.so`) x86-64 GNU ld lets the weak shared definition supply the
/// copy-relocated variable and prints `102`, and bald agrees there.
///
/// bald prints `102` for the versioned library as well: it binds `var1` to
/// `libv.so`'s `var1@V1` (copy relocation) and drops the COMMON. The
/// COMMON/shared replay (crates/bald-resolve-dso-commons/src/replay.rs,
/// the `Event::Common` arm keeping a referenced weak shared definition
/// when `needs_copy`) does not distinguish a versioned weak definition,
/// which GNU ld never lets displace a later COMMON.
#[test]
fn gnu_versioned_weak_shared_definition_does_not_displace_a_later_common() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint main(void) { printf(\"%d\\n\", var1[0]); return 0; }\n",
    );
    case.write("v.c", "__attribute__((weak)) int var1[1] = {102};\n");
    case.write("v.map", "V1 { global: *; };\n");
    case.write("c.c", "int var1[1];\n");
    case.cc(&["-O1", "-fPIC", "-shared", "v.c", "-Wl,--version-script=v.map", "-o", "libv.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c.c"]);
    let out = case.link_and_run("prog", &["-Wl,--no-as-needed", "m.o", "-lv", "c.o"]);
    assert_eq!(out, "0\n", "c.o's COMMON must stay (GNU ld 2.44: 0)");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz36.py`
/// x86_64 LTO seeds 5013 and 5131; GCC 13 `-flto` and clang 18 LLVMgold
/// behave the same). Libraries placed before the objects (`LDFLAGS=-lfoo`)
/// with Ubuntu's default `--as-needed` give this order.
///
/// Reference: GNU ld reads `--as-needed` `libfirst.so` before anything
/// references `foo`, so it is not needed and its definitions are dropped;
/// the LTO plugin's rescan after code generation starts at the first
/// claimed IR file (`u_ir.o`, unrelated to `foo`), so it never returns to
/// `libfirst.so`. `m.o`'s `foo` binds to the later `libsecond.so`: GNU ld
/// 2.44 prints `2` and `libfirst.so` is not in `DT_NEEDED`. Without the IR
/// object, or with `m.o` itself compiled `-flto`, bald agrees.
///
/// bald binds `foo` to `libfirst.so` and keeps it needed: it prints `1`
/// (with `m.o` before `u_ir.o` too). In a `-shared` link with only
/// `libfirst.so` the output gains a `DT_NEEDED` and a versioned
/// reference GNU ld does not record, and with a protected definition in
/// `libfirst.so` bald refuses the link ("copy relocation against
/// non-copyable protected symbol"). The GNU-mode plugin-time `--as-needed`
/// demand (crates/bald-link-lto-plugin/src/runtime.rs with
/// crates/bald-resolve-extract-demand `demanded`) counts native references
/// that follow a library as demanding it.
#[test]
fn gnu_lto_rescan_does_not_revisit_an_as_needed_library_before_the_ir_objects() {
    let Some(case) = Case::new() else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write("a.c", "int foo(void) { return 1; }\n");
    case.write("b.c", "int foo(void) { return 2; }\n");
    case.write("m.c", "#include <stdio.h>\nint foo(void);\nint main(void) { printf(\"%d\\n\", foo()); return 0; }\n");
    case.write("u.c", "int unrelated(void) { return 1; }\n");
    case.cc(&["-O1", "-fPIC", "-shared", "a.c", "-o", "libfirst.so"]);
    case.cc(&["-O1", "-fPIC", "-shared", "b.c", "-o", "libsecond.so"]);
    case.cc(&["-O1", "-fPIE", "-c", "m.c"]);
    case.cc(&["-O1", "-fPIE", "-flto", "-c", "u.c", "-o", "u_ir.o"]);
    let out = case.link_and_run("prog", &["-flto", "-Wl,--as-needed", "-lfirst", "u_ir.o", "m.o", "-lsecond"]);
    assert_eq!(out, "2\n", "foo must bind to libsecond.so (GNU ld 2.44: 2)");
}

/// Severity: runtime (SIGSEGV). Input: compiler-generated (found
/// by `cvz36.py` x86_64 seed 3756; aarch64 behaves the same).
///
/// Reference: `libi.so` defines `fn` as an IFUNC (`int fn(void)
/// __attribute__((ifunc("resolve")));`); the later object `w.o` has a
/// plain weak definition `__attribute__((weak)) int fn(void) { return 2; }`
/// that takes the name, and `libr.so` calls `fn` through its PLT. GNU ld
/// 2.44 exports the executable's `fn` as `FUNC WEAK` (in `.symtab` too),
/// so the loader binds `libr.so`'s call to it and the program prints
/// `2 2`. With a strong `fn` in `w.o`, or with `w.o` before `libi.so`, bald
/// agrees.
///
/// bald gives the executable's own weak definition the library's type:
/// `fn` is `IFUNC WEAK` in `.dynsym` and `.symtab`. The loader then treats
/// the plain function as a resolver, calls it, and jumps to its return
/// value `2`: the program dies with SIGSEGV. In a `-shared` link the
/// library's exported weak `fn` is mistyped the same way. The GNU
/// read-time type history for a regular weak definition that follows a
/// shared one (crates/bald-resolve-dso-types, `PositionalHistory::
/// WeakDefinition`) carries the shared IFUNC kind onto the regular symbol.
#[test]
fn gnu_regular_weak_definition_after_a_shared_ifunc_keeps_its_function_type() {
    let Some(case) = Case::new() else { return };
    case.write(
        "i.c",
        "static int impl(void) { return 1; }\nstatic void *resolve(void) { return (void *)impl; }\n\
         int fn(void) __attribute__((ifunc(\"resolve\")));\n",
    );
    case.write("r.c", "int fn(void);\nint call_fn(void) { return fn(); }\n");
    case.write("w.c", "__attribute__((weak)) int fn(void) { return 2; }\n");
    case.write(
        "m.c",
        "#include <stdio.h>\nint fn(void);\nint call_fn(void);\n\
         int main(void) { printf(\"%d %d\\n\", fn(), call_fn()); return 0; }\n",
    );
    case.cc(&["-O1", "-fPIC", "-shared", "i.c", "-o", "libi.so"]);
    case.cc(&["-O1", "-fPIC", "-shared", "r.c", "-o", "libr.so"]);
    case.cc(&["-O1", "-fPIE", "-c", "w.c", "m.c"]);
    let (status, out) = case.link_and_run_status("prog", &["-Wl,--no-as-needed", "-li", "w.o", "m.o", "-lr"]);
    assert!(status.success() && out == "2 2\n", "GNU ld 2.44 prints `2 2`; bald's program: {status}, {out:?}");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz36.py`
/// aarch64 LTO seed 11011, clang 18 LLVMgold; GCC 13 `-flto` on x86-64
/// behaves the same; `#pragma GCC visibility push(hidden)` headers give
/// such declarations).
///
/// Reference: `r.o` declares `var1` hidden, so GNU ld ignores the later
/// `--as-needed` `libd.so`'s definition of it (a dynamic definition cannot
/// satisfy a non-default-visibility symbol) and nothing else makes the
/// library needed; `libw.a`'s weak `var1 = 202` is then extracted. GNU ld
/// 2.44 prints `202 -1` (the weak `d_fn` stays null, `libd.so` is not in
/// `DT_NEEDED`) with or without an IR object in the link, and bald agrees
/// without one.
///
/// With any GCC `-flto` object on the line (here an unrelated `u_ir.o`)
/// bald keeps `libd.so` needed and binds `d_fn` to it: it prints `202 7`.
/// The GNU-mode plugin-time `--as-needed` demand
/// (crates/bald-link-lto-plugin/src/runtime.rs with
/// crates/bald-resolve-extract-demand `demanded`) counts `m.o`'s reference
/// as satisfiable by the library without the merged hidden visibility.
/// (Not A34-GCCLTORES-02, whose hidden case is a hidden COMMON definition;
/// here there is no COMMON, only a hidden reference, though both may be
/// the same missing visibility check.)
#[test]
fn gnu_lto_as_needed_library_is_not_needed_for_a_hidden_reference() {
    let Some(case) = Case::new() else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint d_fn(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], d_fn ? d_fn() : -1); return 0; }\n",
    );
    case.write("r.c", "extern int var1[] __attribute__((visibility(\"hidden\")));\nint gr(void) { return var1[0]; }\n");
    case.write("d.c", "int var1[1] = {101};\nint d_fn(void) { return 7; }\n");
    case.write("w.c", "__attribute__((weak)) int var1[1] = {202};\n");
    case.write("u.c", "int unrelated(void) { return 1; }\n");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIE", "-c", "m.c", "r.c", "w.c"]);
    case.cc(&["-O1", "-fPIE", "-flto", "-c", "u.c", "-o", "u_ir.o"]);
    case.ar("libw.a", &["w.o"]);
    let out = case.link_and_run("prog", &["-flto", "m.o", "r.o", "-Wl,--as-needed", "-ld", "libw.a", "u_ir.o"]);
    assert_eq!(out, "202 -1\n", "libd.so must not be needed (GNU ld 2.44: `202 -1`)");
}

/// Severity: runtime. Input: compiler-generated (found by `cvz36.py`
/// aarch64 LTO seed 11001; x86-64 GCC 13 `-flto` behaves the same).
///
/// Reference: GNU ld extracts an archive member for a name that is
/// currently COMMON only if the member has a real (non-COMMON) definition
/// of it. `c_ir.o` (GCC `-flto`, `-fcommon`) holds the COMMON `var1`;
/// `libh.a`'s native member `h.o` has only another COMMON `var1` (plus
/// `g3`), so it is never extracted, and the later `libd.so`'s `var1 = 185`
/// then displaces the COMMON: GNU ld 2.44 prints `185 0` (`g3`, a weak
/// reference in `m.o`, stays null), for `h.o`'s COMMON hidden or not. With
/// `c.o` compiled natively, or without `libd.so`, bald agrees.
///
/// bald extracts `h.o` in the LTO link: `g3` is non-null, and with the
/// member's COMMON declared hidden the merged `var1` becomes a local
/// COMMON, so the program prints `0 1` (for the default-visibility
/// member: `185 1`). The plugin rescan's COMMON-upgrade extraction
/// (crates/bald-resolve-extract-seeds `upgrade_common`,
/// crates/bald-link-lto-plugin/src/runtime.rs) counts a native member's
/// COMMON as an upgrade when the existing COMMON came from an IR file and a
/// later library defines the name.
#[test]
fn gnu_lto_ir_common_does_not_extract_a_common_only_archive_member() {
    let Some(case) = Case::new() else { return };
    if !works("gcc", "-print-file-name=liblto_plugin.so") {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern int var1[];\nint g3(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", var1[0], g3 ? 1 : 0); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) int var1[1];\n");
    case.write(
        "h.c",
        "__attribute__((common, visibility(\"hidden\"))) int var1[1];\nint g3(void) { return var1[0]; }\n",
    );
    case.write("p.c", "__attribute__((common)) int var1[1];\nint g3(void) { return var1[0]; }\n");
    case.write("d.c", "int var1[1] = {185};\n");
    case.cc(&["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-c", "m.c", "h.c", "p.c"]);
    case.cc(&["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c.c", "-o", "c_ir.o"]);
    case.ar("libh.a", &["h.o"]);
    case.ar("libp.a", &["p.o"]);
    let hidden = case.link_and_run("hidden", &["-flto", "-Wl,--no-as-needed", "c_ir.o", "m.o", "libh.a", "-ld"]);
    let plain = case.link_and_run("plain", &["-flto", "-Wl,--no-as-needed", "c_ir.o", "m.o", "libp.a", "-ld"]);
    assert_eq!(
        (hidden.as_str(), plain.as_str()),
        ("185 0\n", "185 0\n"),
        "COMMON-only members must not be extracted (GNU ld 2.44: `185 0` both)"
    );
}
