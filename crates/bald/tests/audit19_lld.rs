#![cfg(target_os = "linux")]
//! Round-19 audit of the ld.lld-personality symbol-resolution, LTO and
//! option-interaction repairs: re-runs of the round-16/17/18 differential
//! fuzzers (archive/`--start-lib` extraction with clang `-flto` bitcode,
//! option combinations, LTO with linker scripts, LTO with version scripts)
//! against LLD 23, and generators extended around the repaired rules.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// LLVMgold for the system clang (bald drives it for bitcode inputs).
fn have_lto() -> bool {
    have("clang")
        && have("llvm-ar")
        && have("llvm-nm")
        && (Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
            || Command::new("llvm-config").arg("--libdir").output().is_ok_and(|output| {
                output.status.success()
                    && Path::new(String::from_utf8_lossy(&output.stdout).trim()).join("LLVMgold.so").exists()
            }))
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bald_executable(), bin.join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// `clang -c -O1 <flags> name.c -o name.o`.
    fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        let c = self.dir.join(format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O1"])
            .args(flags)
            .arg(&c)
            .arg("-o")
            .arg(self.dir.join(format!("{name}.o")))
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, name: &str, members: &[&str]) {
        let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-ar {name}");
    }

    fn linker(&self, bald: bool) -> PathBuf {
        if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) }
    }

    /// Link `args` with clang driving the reference LLD (`bald == false`) or
    /// bald as `ld.lld` into `out`, from the case directory.
    fn link(&self, bald: bool, out: &str, args: &[&str]) -> Output {
        Command::new("clang")
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", self.linker(bald).display()))
            .arg("-o")
            .arg(out)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    fn run(&self, exe: &str) -> String {
        let out = Command::new(self.dir.join(exe)).current_dir(&self.dir).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// Link `args` with both linkers; return (LLD's, bald's) program output,
    /// or bald's diagnostics when bald refuses the link.
    fn both(&self, args: &[&str]) -> (String, String) {
        let reference = self.link(false, "prog_ref", args);
        assert!(reference.status.success(), "LLD link of {args:?}: {}", String::from_utf8_lossy(&reference.stderr));
        let bald = self.link(true, "prog_bald", args);
        let bald = if bald.status.success() {
            self.run("prog_bald")
        } else {
            format!("bald refused the link: {}", String::from_utf8_lossy(&bald.stderr))
        };
        (self.run("prog_ref"), bald)
    }

    /// `llvm-nm` lines (`addr type name`) of the global `.symtab` symbols
    /// called `name`.
    fn globals_named(&self, image: &str, name: &str) -> Vec<String> {
        let out = Command::new("llvm-nm").arg(image).current_dir(&self.dir).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() == 3 && fields[2] == name && fields[1].chars().all(|c| c.is_ascii_uppercase())
            })
            .map(str::to_string)
            .collect()
    }

    fn address_of(&self, image: &str, name: &str) -> Option<String> {
        let out = Command::new("llvm-nm").arg(image).current_dir(&self.dir).output().unwrap();
        String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| fields[0].to_string())
        })
    }
}

/// Severity: runtime. Input: compiler-generated (a static library holding
/// two weak defaults of the same function, e.g. a generic and a compat
/// copy, a `-flto` library whose member also carries a hidden weak copy of
/// it, as `-fvisibility=hidden` C/C++ inline or fallback definitions are,
/// and `-u f0` on the link line; round-17 fuzzer seed 113 re-run, reduced).
///
/// LLD 23 extracts only the first lazy provider of `-u f0` (`lib0.a`'s
/// `a02.o`) and keeps its definition; a later bitcode member's hidden weak
/// copy (LTO drops it, the native weak one prevails) does not change that:
/// the program prints `ctor a02`, `a02:f0`. The round-17 repair
/// (`lld_lto_link_extracts_only_the_first_archive_provider`) made bald
/// match for ordinary references, but with `-u f0` (or `EXTERN(f0)` in a
/// script) and the hidden weak bitcode copy bald also extracts the second
/// member `a03.o`, runs its constructor and calls its `f0` instead. With a
/// hidden strong bitcode definition and a weak one in `main.o`, the same
/// `-u f0` makes bald extract a native library's strong `f0` too and refuse
/// the link ("duplicate symbol: f0"), which LLD links (seed 5184).
#[test]
fn lld_undefined_option_with_a_hidden_bitcode_definition_extracts_no_extra_provider() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    let member = |name: &str| {
        format!(
            "#include <stdio.h>\n__attribute__((weak)) const char *f0(void) {{ return \"{name}:f0\"; }}\n\
             __attribute__((constructor)) static void ctor(void) {{ puts(\"ctor {name}\"); }}\n"
        )
    };
    t.cc("a02", &member("a02"), &[]);
    t.cc("a03", &member("a03"), &[]);
    t.cc(
        "a21",
        "__attribute__((weak, visibility(\"hidden\"))) const char *f0(void) { return \"a21:f0\"; }\n\
         long m_a21(void) { return 196; }\n",
        &["-flto"],
    );
    t.cc(
        "main",
        "#include <stdio.h>\nconst char *f0(void);\nlong m_a21(void);\n\
         int main(void) { printf(\"%s %ld\\n\", f0(), m_a21()); return 0; }\n",
        &[],
    );
    t.ar("lib0.a", &["a02.o", "a03.o"]);
    t.ar("lib2.a", &["a21.o"]);
    let (reference, bald) = t.both(&["-flto", "main.o", "lib0.a", "lib2.a"]);
    assert_eq!(bald, reference, "without -u bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "-Wl,-u,f0", "main.o", "lib0.a", "lib2.a"]);
    assert_eq!(reference, "ctor a02\na02:f0 196\n", "LLD 23 extracts only lib0.a's first provider of f0");
    assert_eq!(bald, reference, "-u f0 must not make bald extract and prefer lib0.a's second weak f0");

    // Seed 5184 (extended generator): `main.o` defines `f0` weakly and a
    // bitcode member defines it hidden; `-u f0` makes bald extract a native
    // archive's strong `f0` as well and refuse the link as a duplicate.
    t.cc(
        "wmain",
        "#include <stdio.h>\n__attribute__((weak)) const char *f0(void) { return \"main\"; }\nlong m_a10(void);\n\
         int main(void) { printf(\"%s %ld\\n\", f0(), m_a10()); return 0; }\n",
        &[],
    );
    t.cc("strong", "const char *f0(void) { return \"strong\"; }\n", &[]);
    t.cc(
        "hid",
        "__attribute__((visibility(\"hidden\"))) const char *f0(void) { return \"hid\"; }\nlong m_a10(void) { return 1; }\n",
        &["-flto"],
    );
    t.ar("libstrong.a", &["strong.o"]);
    t.ar("libhid.a", &["hid.o"]);
    let (reference, bald) = t.both(&["-flto", "wmain.o", "libstrong.a", "libhid.a"]);
    assert_eq!(bald, reference, "without -u bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "-Wl,-u,f0", "wmain.o", "libstrong.a", "libhid.a"]);
    assert_eq!(reference, "hid 1\n", "LLD 23 never extracts libstrong.a: main.o defines f0");
    assert_eq!(bald, reference, "-u f0 must not extract libstrong.a for a defined f0");
}

/// Severity: wrong-output. Input: compiler-generated (an all-`-flto` C
/// program whose overridable hook is defined in a static library, linked
/// with the firmware/SDK idiom `PROVIDE(hook = dflt);` that supplies a
/// default; round-18 LTO+script fuzzer seeds 5299, 5392 and 5421 re-run,
/// reduced).
///
/// A `PROVIDE` only defines its symbol when the link leaves it undefined.
/// Here `libh.a(h.o)` defines `hook` (and `dflt`) and is extracted for
/// `main.o`'s call; LTO internalizes and inlines it, so LLD 23's
/// executable has no global `hook` at all (and none at `dflt`). bald lets
/// the `PROVIDE` fire anyway and writes a global `hook` in `.symtab` at
/// `dflt`'s address, beside the real (local) `hook`; with the bitcode in a
/// plain object instead of an archive it matches LLD. Debuggers and
/// symbolizers resolve `hook` to the default handler: `gdb`'s `break hook`
/// stops in `dflt` and `call hook(1)` runs the wrong function. When the
/// default the `PROVIDE` names is not defined in the link, bald refuses
/// the link that LLD accepts.
#[test]
fn lld_provide_stays_inactive_for_an_archive_bitcode_definition_after_lto() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar, llvm-nm and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc(
        "h",
        "int dflt(int x) { return x + 10; }\n__attribute__((noinline)) int hook(int x) { return 7000 + x; }\n",
        &["-flto"],
    );
    t.cc(
        "main",
        "#include <stdio.h>\nint hook(int);\n\
         int main(int argc, char **argv) { printf(\"hook %d\\n\", hook(argc)); return 0; }\n",
        &["-flto"],
    );
    t.ar("libh.a", &["h.o"]);
    t.write("defaults.ld", "PROVIDE(hook = dflt);\n");
    let mut seen = Vec::new();
    for bald in [false, true] {
        let image = if bald { "prog_bald" } else { "prog_ref" };
        let out = t.link(bald, image, &["-flto", "-no-pie", "main.o", "libh.a", "defaults.ld"]);
        assert!(out.status.success(), "{image}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(t.run(image), "hook 7001\n", "{image} calls the library's hook");
        let globals = t.globals_named(image, "hook");
        let at_default = t.address_of(image, "dflt").is_some_and(|dflt| globals.iter().any(|g| g.starts_with(&dflt)));
        seen.push((globals.len(), at_default));
    }
    assert_eq!(seen[0], (0, false), "LLD 23 writes no global hook: the archive defines it, the PROVIDE stays inactive");
    assert_eq!(seen[1], seen[0], "bald writes a global hook at dflt's address in .symtab");

    // Seed 5583 (extended generator): when the PROVIDE's default does not
    // exist in this configuration, LLD never evaluates it; bald refuses the
    // link ("undefined symbol `board_hook` in a script expression").
    t.write("board.ld", "PROVIDE(hook = board_hook);\n");
    let (reference, bald) = t.both(&["-flto", "-no-pie", "main.o", "libh.a", "board.ld"]);
    assert_eq!(reference, "hook 7001\n", "LLD 23 leaves the inactive PROVIDE unevaluated");
    assert_eq!(bald, reference, "bald evaluates a PROVIDE whose symbol an archive's bitcode member defines");
}

/// Severity: runtime. Input: compiler-generated (a C program with a
/// tentative definition `int v1;` built `-fcommon`, as legacy C and
/// Fortran-interop code is, linked after its libraries: a `-flto` library
/// whose member defines `v1` and a weak default `f0`, a native library
/// with a weak default `v0`, and a later native library with strong
/// overrides of `f0`, `v0` and a weak `v1`; round-17 fuzzer seed 27 re-run,
/// reduced).
///
/// LLD 23 extracts a member only for a symbol that is still undefined:
/// `main.o`'s references pull `libweak.a` (weak `v0`) and the bitcode
/// member (weak `f0`, whose `v1` replaces the COMMON) backward, so nothing
/// is left for `libstrong.a` and the program prints `f0=ir v0=197`. The
/// round-17 repair (`lld_lto_link_does_not_extract_for_a_weakly_defined_
/// name_after_a_backward_reference`) fixed the plain case, but when the
/// extracted bitcode member also defines a name `main.o` has as COMMON,
/// bald still extracts `libstrong.a`'s member, whose strong `f0` and `v0`
/// then replace the weak ones (`f0=strong v0=193`). Without the COMMON,
/// or with the member compiled natively, bald matches LLD.
///
/// The same over-extraction shows without a COMMON (extended generator,
/// seed 223, reduced): `main.o -ls1 libl1.a libl0.a o1.o`, where `libs1.so`
/// satisfies `main.o`'s `f1` when `libl1.a` is scanned, the later `o1.o`
/// defines `f1` weakly, and `libl1.a`'s member (strong `f1`, a constructor)
/// also carries a weak copy of `v1`, which `libl0.a`'s bitcode member defines.
/// LLD 23 never extracts `libl1.a` (`f1=o1`); bald does (`ctor l1`,
/// `f1=l1`), and matches LLD once `libl0.a`'s member is native. In both
/// shapes the member bald wrongly extracts defines a name a bitcode member
/// also defines.
#[test]
fn lld_member_sharing_a_name_with_bitcode_is_not_extracted_for_defined_names() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    let ir = "__attribute__((weak)) const char *f0(void) { return \"ir\"; }\nint v1 = 194;\n";
    t.cc("ir", ir, &["-flto"]);
    t.cc("irn", ir, &[]);
    t.cc("weak", "__attribute__((weak)) int v0 = 197;\n", &[]);
    t.cc(
        "strong",
        "const char *f0(void) { return \"strong\"; }\nint v0 = 193;\n__attribute__((weak)) int v1 = 193;\n",
        &[],
    );
    t.cc(
        "main",
        "#include <stdio.h>\nint v1;\nextern int v0;\nconst char *f0(void);\n\
         int main(void) { printf(\"f0=%s v0=%d\\n\", f0(), v0); return 0; }\n",
        &["-fcommon"],
    );
    t.ar("libir.a", &["ir.o"]);
    t.ar("libirn.a", &["irn.o"]);
    t.ar("libweak.a", &["weak.o"]);
    t.ar("libstrong.a", &["strong.o"]);
    let (reference, bald) = t.both(&["-flto", "libirn.a", "libweak.a", "main.o", "libstrong.a"]);
    assert_eq!(bald, reference, "with a native member bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "libir.a", "libweak.a", "main.o", "libstrong.a"]);
    assert_eq!(reference, "f0=ir v0=197\n", "LLD 23 never extracts libstrong.a: f0 and v0 are defined");
    assert_eq!(bald, reference, "bald extracts libstrong.a for names the backward-extracted members define weakly");

    let so = t.dir.join("libs1.so");
    let out = Command::new("clang")
        .args(["-shared", "-fPIC", "-x", "c", "-", "-o"])
        .arg(&so)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(b"const char *f1(void) { return \"s1\"; }\n")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(out.status.success(), "clang libs1.so");
    t.cc(
        "l1",
        "#include <stdio.h>\n__attribute__((weak)) int v1 = 197;\nconst char *f1(void) { return \"l1\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor l1\"); }\n",
        &[],
    );
    let l0 = "int v1 = 193;\nlong m_l0(void) { return 193; }\n";
    t.cc("l0", l0, &["-flto"]);
    t.cc("l0n", l0, &[]);
    t.cc("o1", "__attribute__((weak)) const char *f1(void) { return \"o1\"; }\n", &[]);
    t.cc(
        "main1",
        "#include <stdio.h>\nconst char *f1(void);\nlong m_l0(void);\n\
         int main(void) { printf(\"f1=%s %ld\\n\", f1(), m_l0()); return 0; }\n",
        &[],
    );
    t.ar("libl1.a", &["l1.o"]);
    t.ar("libl0.a", &["l0.o"]);
    t.ar("libl0n.a", &["l0n.o"]);
    let line = |l0: &'static str| ["-flto", "main1.o", "-L.", "-Wl,-rpath,$ORIGIN", "-ls1", "libl1.a", l0, "o1.o"];
    let (reference, bald) = t.both(&line("libl0n.a"));
    assert_eq!(bald, reference, "with a native libl0.a member bald already matches LLD");
    let (reference, bald) = t.both(&line("libl0.a"));
    assert_eq!(reference, "f1=o1 193\n", "LLD 23 never extracts libl1.a: libs1.so, then o1.o, define f1");
    assert_eq!(bald, reference, "bald extracts libl1.a for a defined f1 because its member shares v1 with bitcode");
}

/// Severity: runtime. Input: compiler-generated (a static library of
/// self-registering plugins, each member's constructor registers it, pulled
/// in whole with `--undefined-glob='m_a0*'`, and a program that also probes
/// one plugin's entry point through a weak reference; extended
/// `--undefined-glob` generator seed 5617, reduced).
///
/// LLD 23 handles `--undefined-glob` after reading every input, walking its
/// symbol table in insertion order and extracting each matching lazy
/// symbol's member. `main.o`'s weak reference inserts `m_a02` before
/// `lib.a` is read, so `a02.o` is extracted first and its constructor runs
/// first (`ctor a02`, `ctor a01`, `ctor a03`); without that reference the
/// order is the archive's. The round-17 repair
/// (`lld_undefined_glob_extracts_members_in_option_order`) orders matches by
/// option, but within one option bald still extracts in archive order
/// (`ctor a01`, `ctor a02`, ...), so registration order, and anything that
/// depends on it, differs from LLD's. Native and bitcode members alike.
#[test]
fn lld_undefined_glob_extracts_in_symbol_table_order() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    for member in ["a01", "a02", "a03"] {
        t.cc(
            member,
            &format!(
                "#include <stdio.h>\nlong m_{member}(void) {{ return 1; }}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {member}\"); }}\n"
            ),
            &[],
        );
    }
    t.cc(
        "main",
        "#include <stdio.h>\nextern long m_a02(void) __attribute__((weak));\n\
         int main(void) { printf(\"m_a02=%ld\\n\", m_a02 ? m_a02() : -1L); return 0; }\n",
        &[],
    );
    t.cc("plain", "int main(void) { return 0; }\n", &[]);
    t.ar("lib.a", &["a01.o", "a02.o", "a03.o"]);
    let (reference, bald) = t.both(&["plain.o", "lib.a", "-Wl,--undefined-glob=m_a0*"]);
    assert_eq!(bald, reference, "without the weak reference bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "lib.a", "-Wl,--undefined-glob=m_a0*"]);
    assert_eq!(reference, "ctor a02\nctor a01\nctor a03\nm_a02=1\n", "LLD 23 extracts m_a02's member first");
    assert_eq!(bald, reference, "--undefined-glob must extract in symbol-table order, not archive order");
}
