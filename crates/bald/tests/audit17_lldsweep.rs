#![cfg(target_os = "linux")]
//! Round-17 sweep of the ld.lld-personality symbol-resolution and LTO
//! repairs: differential fuzzing of archive (regular, thin, `--start-lib`)
//! extraction, shared libraries and clang `-flto`/`-flto=thin` bitcode mixed
//! with native objects against LLD 23, observing which definition wins,
//! constructor order, `.dynsym`, `DT_NEEDED` and IRELATIVE order.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// LLVMgold for the system clang (bald drives it for bitcode inputs).
fn have_lto() -> bool {
    have("clang")
        && have("llvm-ar")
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

    /// `clang -c -O1 -fPIC <flags> name.c -o name.o`.
    fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        let c = self.dir.join(format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O1", "-fPIC"])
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
    fn link(&self, bald: bool, out: &str, args: &[&str]) -> std::process::Output {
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

    /// Run `ld.lld args` directly (reference or bald).
    fn ld(&self, bald: bool, args: &[&str]) -> std::process::Output {
        Command::new(self.linker(bald)).env("BALD_CACHE", "0").args(args).current_dir(&self.dir).output().unwrap()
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

    /// Whether `file` defines the global `name` (`llvm-nm --defined-only`).
    fn defines(&self, file: &str, name: &str) -> bool {
        let out = Command::new("llvm-nm").arg("--defined-only").arg(self.dir.join(file)).output().unwrap();
        String::from_utf8_lossy(&out.stdout).lines().any(|l| l.split_whitespace().last() == Some(name))
    }
}

/// An unrelated bitcode object: its presence alone makes the link LTO.
const UNRELATED_IR: &str = "int lto_unrelated(void) { return 3; }\n";

/// Severity: rejection. Input: compiler-generated (a partly `-flto` C
/// program and a static library in which two members define the same
/// function, e.g. a generic and a tuned implementation, or a library and
/// its compat shim archived together; round-17 fuzzer seeds 27 and 113).
///
/// LLD 23 extracts the first lazy provider of an undefined symbol and no
/// other: with `lib.a = [f1.o (int f(void) { return 1; }) f2.o (... 2)]`,
/// `main.o lib.a` takes `f1.o` only. bald matches that in a native link,
/// but as soon as any input is bitcode (here an unrelated `-flto` or
/// `-flto=thin` object) it extracts both members and refuses the link with
/// "duplicate symbol: f" (with `-u f`, or with the library before
/// `main.o`, too; across two archives it happens for a reference from a
/// later object). With weak copies it links but silently takes the wrong
/// member's definition and runs its constructors.
#[test]
fn lld_lto_link_extracts_only_the_first_archive_provider() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("f1", "int f(void) { return 1; }\n", &[]);
    t.cc("f2", "int f(void) { return 2; }\n", &[]);
    t.cc("main", "#include <stdio.h>\nint f(void);\nint main(void) { printf(\"f=%d\\n\", f()); return 0; }\n", &[]);
    t.cc("ir", UNRELATED_IR, &["-flto"]);
    t.ar("lib.a", &["f1.o", "f2.o"]);
    let (reference, bald) = t.both(&["main.o", "lib.a"]);
    assert_eq!(bald, reference, "without LTO bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "main.o", "lib.a", "ir.o"]);
    assert_eq!(reference, "f=1\n", "LLD 23 extracts only lib.a's first provider of f");
    assert_eq!(bald, reference, "an LTO input must not make bald extract the second provider");

    t.ar("lib1.a", &["f1.o"]);
    t.ar("lib2.a", &["f2.o"]);
    let (reference, bald) = t.both(&["-flto", "lib1.a", "lib2.a", "main.o", "ir.o"]);
    assert_eq!(reference, "f=1\n", "LLD 23 extracts lib1.a's member for main.o's later reference");
    assert_eq!(bald, reference, "a backward reference must extract only the first provider in an LTO link");
}

/// Severity: runtime. Input: compiler-generated (a partly `-flto` C
/// program with a weak default in an object and an override in a static
/// library, libraries interleaved with objects; round-17 fuzzer seeds 260
/// and 855).
///
/// LLD 23 never extracts an archive member for a symbol that is already
/// defined, weakly or not. `main.o lib1.a o0.o lib2.a ir.o`, where `main.o`
/// calls `f1`, `o0.o` defines `f1` weakly and pulls `lib1.a`'s member
/// backward (it calls `m_a00`), and `lib2.a` has a strong `f1` with a
/// constructor: LLD keeps `o0.o`'s `f1` and leaves `lib2.a` alone (`o0 7`).
/// bald does too without bitcode, but with an unrelated `-flto` object in
/// the link it extracts `lib2.a`'s member, whose strong `f1` then replaces
/// the weak one and whose constructor runs (`ctor l2`, `l2 7`). Without the
/// backward extraction (`main.o o0.o lib1.a lib2.a`) bald matches LLD.
#[test]
fn lld_lto_link_does_not_extract_for_a_weakly_defined_name_after_a_backward_reference() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("ir", UNRELATED_IR, &["-flto"]);
    t.cc(
        "m",
        "#include <stdio.h>\nconst char *f1(void);\nlong m_o0(void);\nint main(void) { printf(\"%s %ld\\n\", f1(), m_o0()); return 0; }\n",
        &[],
    );
    t.cc("o0", "__attribute__((weak)) const char *f1(void) { return \"o0\"; }\nlong m_a00(void);\nlong m_o0(void) { return m_a00(); }\n", &[]);
    t.cc("l1", "long m_a00(void) { return 7; }\n", &[]);
    t.cc(
        "l2",
        "#include <stdio.h>\nconst char *f1(void) { return \"l2\"; }\n__attribute__((constructor)) static void c(void) { puts(\"ctor l2\"); }\n",
        &[],
    );
    t.ar("lib1.a", &["l1.o"]);
    t.ar("lib2.a", &["l2.o"]);
    let (reference, bald) = t.both(&["m.o", "lib1.a", "o0.o", "lib2.a"]);
    assert_eq!(bald, reference, "without LTO bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "m.o", "lib1.a", "o0.o", "lib2.a", "ir.o"]);
    assert_eq!(reference, "o0 7\n", "LLD 23 keeps o0.o's weak f1 and never extracts lib2.a");
    assert_eq!(bald, reference, "a weakly defined name must not extract a member in an LTO link");

    // Seed 855: a later object's weak copy of a name an extracted member
    // defines strongly makes bald extract a member that only has a COMMON
    // of another, already defined, name.
    t.cc("d", "int v0 = 195;\nint v1 = 195;\n", &[]);
    t.cc(
        "c",
        "#include <stdio.h>\n__attribute__((common)) int v0;\n__attribute__((constructor)) static void c(void) { puts(\"ctor c\"); }\n",
        &[],
    );
    t.cc("w", "__attribute__((weak)) int v1 = 160;\n", &[]);
    t.cc("v", "#include <stdio.h>\nextern int v0;\nint main(void) { printf(\"v0=%d\\n\", v0); return 0; }\n", &[]);
    t.ar("libd.a", &["d.o"]);
    t.ar("libc.a", &["c.o"]);
    let (reference, bald) = t.both(&["v.o", "libd.a", "libc.a", "w.o"]);
    assert_eq!(bald, reference, "without LTO bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "v.o", "libd.a", "libc.a", "w.o", "ir.o"]);
    assert_eq!(reference, "v0=195\n", "LLD 23 never extracts libc.a: v0 is defined");
    assert_eq!(bald, reference, "a later weak definition must not extract an unrelated member in an LTO link");
}
/// Severity: runtime. Input: compiler-generated (`-flto` static library
/// members with weak defaults, linked with the library first on the
/// command line; round-17 fuzzer seed 232).
///
/// LLD 23 adds an archive member's symbols when a reference extracts it,
/// so among weak definitions the one loaded first wins. With `lib.a
/// main.o`, where `main.o` defines `int t0 = 1` weakly and strongly calls
/// `f3`, and `lib.a`'s bitcode member defines `f3` and its own weak `t0 =
/// 2`, `main.o` loads first and LLD keeps its `t0` (prints `1`). The
/// round-13 repair makes bald match this for a native member, but for a
/// bitcode member bald lets the member's weak `t0` win (prints `2`), as
/// if it had loaded at the archive's position before `main.o`.
#[test]
fn lld_backward_extracted_bitcode_member_does_not_win_the_weak_tie() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    let member = "__attribute__((weak)) int t0 = 2;\n__attribute__((weak)) const char *f3(void) { return \"a:f3\"; }\n";
    t.cc("an", member, &[]);
    t.cc("a", member, &["-flto"]);
    t.cc(
        "main",
        "#include <stdio.h>\n__attribute__((weak)) int t0 = 1;\nconst char *f3(void);\nint main(void) { printf(\"%d %s\\n\", t0, f3()); return 0; }\n",
        &[],
    );
    t.ar("libn.a", &["an.o"]);
    t.ar("lib.a", &["a.o"]);
    let (reference, bald) = t.both(&["-flto", "libn.a", "main.o"]);
    assert_eq!(bald, reference, "with a native member bald already matches LLD");
    let (reference, bald) = t.both(&["-flto", "lib.a", "main.o"]);
    assert_eq!(reference, "1 a:f3\n", "LLD 23 keeps main.o's weak t0, loaded before the member");
    assert_eq!(bald, reference, "the bitcode member extracted by main.o must not win the weak tie");
}

/// Severity: crash. Input: compiler-generated (a versioned shared library:
/// one translation unit calls `foo`, another defines it as the default
/// version with `__asm__(".symver foo_v2, foo@@V2")`, as libraries that keep
/// compatibility versions do; found while sweeping `--exclude-libs` with
/// versioned archive members).
///
/// LLD 23 links `clang -shared u.o d.o -Wl,--version-script=v.map`, where
/// `u.o` references `foo` and `d.o` defines `foo@@V2`, and exports
/// `foo@@V2`. bald (the debug build) panics in
/// `bald-symbol-insertion/src/lib.rs` (`debug_assert_eq!(id, hashed(...))`
/// in `RankPlan` construction): for the object's `foo@@V2` the resolved
/// global id (`foo`) is not the hash of the versioned spelling. Without the
/// earlier undefined reference, or with only a non-default `foo@V1`, it
/// links.
#[test]
fn lld_default_versioned_definition_after_a_reference_links() {
    if !have("clang") {
        eprintln!("skipping: needs clang");
        return;
    }
    let t = Case::new();
    t.cc("u", "int foo(void);\nint api(void) { return foo(); }\n", &[]);
    t.cc("d", "int foo_v2(void) { return 2; }\n__asm__(\".symver foo_v2, foo@@V2\");\n", &[]);
    std::fs::write(t.dir.join("v.map"), "V1 { global: foo; api; };\nV2 { global: foo; } V1;\n").unwrap();
    let args = ["-shared", "u.o", "d.o", "-Wl,--version-script=v.map"];
    let reference = t.link(false, "ref.so", &args);
    assert!(reference.status.success(), "LLD: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = t.link(true, "bald.so", &args);
    let stderr = String::from_utf8_lossy(&bald.stderr);
    assert!(!stderr.contains("panicked"), "bald panicked: {stderr}");
    assert!(bald.status.success(), "bald refused the link: {stderr}");
}
