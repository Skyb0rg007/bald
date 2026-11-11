#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-42 realistic project-build audit: the round-39/40 project matrix
//! (cmake C++, autotools/libtool C, Python extensions, Rust, hello-world
//! matrix, aarch64/riscv64/ppc64le/s390x cross builds under qemu) re-run
//! after the large repair batch, incremental edit/rebuild loops over
//! `--gc-sections` plugin tables, `--icf=all` and archives with
//! constructors, and a random multi-library project generator
//! (`projgen4.py`: `projgen2.py`'s chains of static and shared libraries
//! plus `-fcommon` tentative, initialized and weak definitions of shared
//! names, under GCC LTO and Clang LTO). These are its reductions.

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
    /// A scratch directory with `bald/` and `gnu/` driver directories
    /// holding `ld` and `ld.bfd`; `None` (test skipped) when a tool is
    /// missing.
    fn new(tools: &[&str]) -> Option<Self> {
        for tool in tools {
            if !works(tool, &["--version"]) {
                eprintln!("skipping: {tool} unavailable");
                return None;
            }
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

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) -> bool {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        if !out.status.success() {
            eprintln!("skipping: {program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
        out.status.success()
    }

    /// `<driver> <driver_args> -B<linker>/ -L. <args> -o <out>`, then runs
    /// the program: its output and its `DT_NEEDED` names, or
    /// `link failed: <diagnostics>`.
    fn link_and_run(&self, driver: &[&str], linker: &str, out: &str, args: &[&str]) -> String {
        let link = Command::new(driver[0])
            .args(&driver[1..])
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-L.")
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
        let dynamic = Command::new("readelf").args(["-dW", out]).current_dir(&self.dir).output().unwrap();
        let needed: Vec<String> = String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1).map(|name| name.trim_end_matches(']').to_owned()))
            .collect();
        format!("{}needed: {}\n", String::from_utf8_lossy(&run.stdout), needed.join(" "))
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it
    /// still gives `expected`. Returns bald's result.
    fn reference_then_bald(&self, driver: &[&str], out: &str, args: &[&str], expected: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run(driver, "gnu", &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        self.link_and_run(driver, "bald", &format!("{out}.bald"), args)
    }
}

/// Severity: rejection (and, without the weak reference, a `DT_NEEDED`
/// library GNU ld leaves out). Input: compiler-generated (legacy C built
/// with `-fcommon` and GCC `-flto=auto`: a program with a tentative
/// definition, an LTO static library whose member has a tentative
/// definition of the same name and an unused function calling into a
/// shared library, and that library after `--as-needed` (Ubuntu's default);
/// `projgen4.py` seed 4202 with gcc `-flto=auto`, a chain `libl0.a libl1.so`
/// where `libl0.a`'s C member holds `int cm0;` beside a function calling
/// `l1_f0_fn0`, reduced. Seed 4211 shows the same rule as an extra
/// undefined `.dynsym` entry).
///
/// Rule (GNU ld 2.44 with the GCC plugin): a COMMON in a regular object
/// makes GNU ld look into archive members for a definition of that name.
/// For an IR member, the plugin claims the member to show its symbols; the
/// member's code takes part in LTO (`member_fn 6`), but its undefined
/// references are never entered in GNU ld's symbol table. Once the
/// generated code no longer calls `lib_fn` (only the program's weak
/// reference is left), `libext.so` is not needed and `lib_fn` stays a null
/// weak symbol: `member_fn 6`, `lib_fn -1`, `common 0`, `DT_NEEDED` only
/// `libc.so.6`. With the member loaded for a strong reference instead, GNU
/// ld and bald both keep `libext.so`.
///
/// bald fails the link: "undefined reference to `lib_fn` (no retained
/// provider for its live reference)". Without the program's weak `lib_fn`
/// reference bald links but records `libext.so` in `DT_NEEDED`; Clang's
/// LLVMgold full LTO gives the same error.
///
/// Likely: crates/bald-lto-rescan/src/reload.rs (`preserve`: the probed
/// member's references count as original IR references for the as-needed
/// reload) with crates/bald-link-lto-select/src/probes.rs.
#[test]
fn gnu_gcc_lto_common_probed_member_references_do_not_need_an_as_needed_library() {
    let Some(case) = Case::new(&["gcc", "gcc-ar"]) else { return };
    case.write(
        "main.c",
        "#include <stdio.h>\n\
         __attribute__((weak)) int member_fn(int);\n\
         __attribute__((weak)) int lib_fn(int);\n\
         int shared_common;\n\
         int main(void) {\n\
         \x20 printf(\"member_fn %d\\n\", member_fn ? member_fn(1) : -1);\n\
         \x20 printf(\"lib_fn %d\\n\", lib_fn ? lib_fn(1) : -1);\n\
         \x20 printf(\"common %d\\n\", shared_common);\n\
         \x20 return 0;\n\
         }\n",
    );
    case.write(
        "member.c",
        "int lib_fn(int);\n\
         int member_fn(int x) { return x * 6; }\n\
         int member_other(int x) { return lib_fn(x); }\n\
         int shared_common;\n",
    );
    case.write("ext.c", "int lib_fn(int x) { return x * 2; }\n");
    if !case.run("gcc", &["-O2", "-fPIC", "-shared", "ext.c", "-o", "libext.so"])
        || !case.run("gcc", &["-O2", "-fcommon", "-flto=auto", "-fPIC", "-c", "member.c"])
        || !case.run("gcc-ar", &["rcs", "libprobe.a", "member.o"])
        || !case.run("gcc", &["-O2", "-fcommon", "-flto=auto", "-fPIE", "-c", "main.c"])
    {
        return;
    }
    let args = ["-O2", "-flto=auto", "-pie", "main.o", "-lprobe", "-Wl,--as-needed", "-lext"];
    let expected = "member_fn 6\nlib_fn -1\ncommon 0\nneeded: libc.so.6\n";
    let bald = case.reference_then_bald(&["gcc"], "app", &args, expected);
    assert_eq!(bald, expected, "the probed member's dead `lib_fn` reference must not demand libext.so");
}

/// Severity: rejection. Input: compiler-generated (legacy C built with
/// `-fcommon` and Clang full `-flto`, linked by GNU ld through LLVMgold
/// (`-fuse-ld=bfd`): a PIE program with a tentative definition and a weak
/// reference to a function of an LTO archive member that also has a
/// tentative definition of the same name; `projgen4.py` seeds 4202 and
/// 4211 with clang LTO, a static library member holding `int cm0;` (or a
/// weak `int cm1 = 15;`) beside a function `main.c` only weakly
/// references, reduced).
///
/// Rule (GNU ld 2.44 with LLVMgold): the COMMON makes GNU ld show the IR
/// member to the plugin, but none of the member's definitions enter GNU
/// ld's symbol table, so `member_fn` stays undefined weak: the plugin's
/// resolution gives `main.o`'s `member_fn` no flags (not final in the
/// linkage unit) and the member's `member_fn` is not prevailing. LLVM then
/// reaches `member_fn` through the GOT, and the PIE links and prints
/// `member ctor` (LLVM keeps the probed module's constructor), then
/// `member_fn -1 common 0`.
///
/// bald's resolution (`-plugin-opt=save-temps`) marks `member_fn` final in
/// the linkage unit (`l`) in both modules though neither prevails, so LLVM
/// emits a PC-relative `R_X86_64_PC32` to a symbol nothing defines and bald
/// rejects the link: "R_X86_64_PC32 against `member_fn` cannot bind to an
/// undefined weak symbol the loader may bind in a PIE". (With ThinLTO GNU
/// ld 2.44 rejects this small case as well; within the generated projects
/// it linked.)
///
/// Likely: crates/bald-lto-resolution/src/lib.rs (`settle`: a probed,
/// non-prevailing LLVM member's definition still sets the name's
/// final-definition flag) with crates/bald-link-lto-select/src/probes.rs.
#[test]
fn gnu_clang_lto_common_probed_member_definition_is_not_final_for_a_weak_reference() {
    let Some(case) = Case::new(&["clang", "llvm-ar"]) else { return };
    case.write(
        "main.c",
        "#include <stdio.h>\n\
         __attribute__((weak)) int member_fn(int);\n\
         int shared_common;\n\
         int main(void) {\n\
         \x20 printf(\"member_fn %d common %d\\n\", member_fn ? member_fn(1) : -1, shared_common);\n\
         \x20 return 0;\n\
         }\n",
    );
    case.write(
        "member.c",
        "#include <stdio.h>\n\
         int member_fn(int x) { return x * 6; }\n\
         int shared_common;\n\
         __attribute__((constructor)) static void member_init(void) { puts(\"member ctor\"); }\n",
    );
    if !case.run("clang", &["-O2", "-fcommon", "-flto", "-fPIE", "-c", "member.c", "main.c"])
        || !case.run("llvm-ar", &["rcs", "libprobe.a", "member.o"])
    {
        return;
    }
    // Skip when clang's GNU-ld driver cannot load LLVMgold here.
    case.write("probe.c", "int main(void) { return 0; }\n");
    if !case.run("clang", &["-fuse-ld=bfd", "-flto", "probe.c", "-o", "probe"]) {
        return;
    }
    let args = ["-O2", "-flto", "-pie", "main.o", "-lprobe"];
    let expected = "member ctor\nmember_fn -1 common 0\nneeded: libc.so.6\n";
    let bald = case.reference_then_bald(&["clang", "-fuse-ld=bfd"], "app", &args, expected);
    assert_eq!(bald, expected, "the probed member's `member_fn` must not be final in the linkage unit");
}

/// Severity: runtime (a shared library's calls bind to a different
/// function). Input: compiler-generated (a GCC `-flto=auto` program whose
/// link line names a shared library before the static library that uses it
/// - the common `LIBS="-lS -lA"` order - with Ubuntu's default
/// `--as-needed`, where both libraries define a weak fallback of the same
/// function; `projgen4.py` seed 4304 with gcc `-flto=auto` and clang
/// `-flto=thin`, a chain `-ll1 -ll3 -ll2 -ll0` where `libl3.so` and an IR
/// member of `libl0.a` both define a weak `dup0`, reduced; seed 4302 shows
/// the same rule as an extra exported `dup0`).
///
/// Rule (GNU ld 2.44, GCC plugin and LLVMgold alike): `gcc -flto=auto
/// main.o -Wl,--as-needed -lS -lA`. When `libS.so` is read nothing refers to
/// it yet, so as an `--as-needed` library it is not needed and its symbols
/// are not entered; only the post-plugin reload of the inputs after the
/// first claimed file brings it back (for `s_call`). At plugin time no
/// shared object defines or references `dup0`, so `a.o`'s weak `dup0` is
/// prevailing and IR-only (LLVMgold resolution `pl`, no `x`): LTO drops it
/// with its only caller `a_dead`, the program exports no `dup0`, and
/// `libS.so`'s `s_call` keeps its own weak `dup0`: `dup0 from libS`, `4`.
/// With `--no-as-needed` both linkers export the member's `dup0`, and
/// `libS.so` calls it.
///
/// bald tells the plugin that `dup0` is visible to regular objects
/// (`plx`) because the dropped `libS.so` defines it, keeps and exports the
/// member's weak `dup0`, and `libS.so` binds to it: `dup0 from member`, `1`.
///
/// Likely: crates/bald-link-lto-plugin runtime.rs / crates/bald-lto-resolution
/// (the GNU-mode plugin resolution counts definitions of an `--as-needed`
/// library that was not needed when it was read).
#[test]
fn gnu_lto_weak_ir_definition_is_ir_only_beside_an_unneeded_as_needed_library() {
    let Some(case) = Case::new(&["gcc", "gcc-ar"]) else { return };
    case.write(
        "s.c",
        "#include <stdio.h>\n\
         __attribute__((weak)) int dup0(int x) { puts(\"dup0 from libS\"); return x + 3; }\n\
         int s_call(int x) { return dup0(x); }\n",
    );
    case.write(
        "a.c",
        "#include <stdio.h>\n\
         int s_call(int);\n\
         __attribute__((weak)) int dup0(int x) { puts(\"dup0 from member\"); return x; }\n\
         int a_fn(int x) { return s_call(x); }\n\
         int a_dead(int x) { return dup0(x); }\n",
    );
    case.write(
        "main.c",
        "#include <stdio.h>\nint a_fn(int);\nint main(void) { printf(\"%d\\n\", a_fn(1)); return 0; }\n",
    );
    if !case.run("gcc", &["-O2", "-fPIC", "-shared", "s.c", "-o", "libS.so"])
        || !case.run("gcc", &["-O2", "-fPIC", "-flto=auto", "-c", "a.c", "main.c"])
        || !case.run("gcc-ar", &["rcs", "libA.a", "a.o"])
    {
        return;
    }
    let args = ["-O2", "-flto=auto", "-pie", "main.o", "-Wl,--as-needed", "-lS", "-lA"];
    let expected = "dup0 from libS\n4\nneeded: libS.so libc.so.6\n";
    let bald = case.reference_then_bald(&["gcc"], "app", &args, expected);
    assert_eq!(bald, expected, "the member's weak `dup0` must stay IR-only and libS.so must keep its own");
}

/// Severity: wrong-output (an extra `DT_NEEDED`: `ldd`, packaging
/// dependency generators and the loader see a library GNU ld leaves out).
/// Input: compiler-generated (a GCC `-flto=auto` program linked with
/// Ubuntu's default `--as-needed` against an LTO static library whose
/// extracted member has an unused function calling into `libl3.so`, then a
/// needed `libl2.so` that itself depends on `libl3.so`, then `-ll3`;
/// `projgen4.py` seed 4305 with gcc `-flto=auto` and clang `-flto=thin`,
/// chain `-ll0 -ll1 -ll2 -ll3`, reduced).
///
/// Rule (GNU ld 2.44, GCC plugin and LLVMgold alike): `gcc -flto=auto
/// main.o -lA -Wl,--as-needed -ll2 -ll3`, where `main.o` uses `member_data`
/// (extracting `libA.a`'s IR `m.o`) and `l2_fn` from `libl2.so`, `m.o`'s
/// unused `member_dead` calls `l3_fn`, and `libl2.so` has `DT_NEEDED
/// libl3.so`. After code generation nothing calls `l3_fn`, and GNU ld
/// treats the eliminated IR reference like a shared library's reference
/// under `--as-needed` (observed; the `ld` manual's "not found in the
/// DT_NEEDED lists of other needed libraries" clause): `libl3.so` is on the
/// `DT_NEEDED` list of the needed `libl2.so`, so it is not needed, and the
/// output needs `libl2.so libc.so.6` only. Without `libl2.so` (no list
/// names `libl3.so`) GNU ld keeps `libl3.so` for the eliminated reference,
/// as docs/compatibility.md describes; with a live call or a native `m.o`
/// it keeps it as well. bald agrees in those cases.
///
/// bald records `libl3.so` in `DT_NEEDED` too.
///
/// Likely: crates/bald-lto-rescan/src/reload.rs (`preserve`: an original IR
/// reference keeps an `--as-needed` library without the
/// already-on-a-needed-list exemption GNU applies) with
/// crates/bald-resolve-extract-demand.
#[test]
fn gnu_lto_dead_ir_reference_does_not_need_a_library_a_needed_library_lists() {
    let Some(case) = Case::new(&["gcc", "gcc-ar"]) else { return };
    case.write("l3.c", "int l3_fn(int x) { return x + 3; }\n");
    case.write("l2.c", "int l3_fn(int);\nint l2_fn(int x) { return l3_fn(x) + 1; }\n");
    case.write(
        "m.c",
        "int l3_fn(int);\n\
         int member_data[4] = {1, 2, 3, 4};\n\
         int member_dead(int x) { return l3_fn(x); }\n",
    );
    case.write(
        "main.c",
        "#include <stdio.h>\n\
         extern int member_data[4];\n\
         int l2_fn(int);\n\
         int main(void) { printf(\"%d %d\\n\", member_data[1], l2_fn(1)); return 0; }\n",
    );
    if !case.run("gcc", &["-O2", "-fPIC", "-shared", "l3.c", "-o", "libl3.so"])
        || !case.run("gcc", &["-O2", "-fPIC", "-shared", "l2.c", "-L.", "-ll3", "-o", "libl2.so"])
        || !case.run("gcc", &["-O2", "-fPIC", "-flto=auto", "-c", "m.c", "main.c"])
        || !case.run("gcc-ar", &["rcs", "libA.a", "m.o"])
    {
        return;
    }
    let args = ["-O2", "-flto=auto", "-pie", "main.o", "-lA", "-Wl,--as-needed", "-ll2", "-ll3"];
    let expected = "2 5\nneeded: libl2.so libc.so.6\n";
    let bald = case.reference_then_bald(&["gcc"], "app", &args, expected);
    assert_eq!(bald, expected, "libl3.so is on libl2.so's DT_NEEDED list; the dead IR reference must not need it");
}
