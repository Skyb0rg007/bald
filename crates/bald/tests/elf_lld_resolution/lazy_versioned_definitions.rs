//! Round-11 audit: ld.lld version-script checks against lazy (archive) and symbol-versioned definitions, compared with LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::PathBuf;
use std::process::{Command, Output};

/// Compile `source` (C, or C++ when `name` ends in `.cc`) as PIC into `t`.
fn object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    let compiler = if name.ends_with(".cc") { "g++" } else { "gcc" };
    output_ok(Command::new(compiler).args(["-fPIC", "-c", "-o"]).arg(&obj).arg(&src), compiler);
    obj
}

fn archive(t: &TestDir, name: &str, member: &PathBuf) -> PathBuf {
    let path = t.path(name);
    output_ok(Command::new("ar").arg("rcs").arg(&path).arg(member), "ar");
    path
}

/// Run the reference LLD (`lld == true`) or bald as ld.lld in `t`'s directory.
fn link(t: &TestDir, lld: bool, args: &[&str]) -> Output {
    let mut command = if lld {
        reference_lld(Flavor::LdLld)
    } else {
        let ld_lld = t.path("ld.lld");
        if !ld_lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
        }
        let mut command = Command::new(ld_lld);
        command.env("BALD_CACHE", "0");
        command
    };
    let out = t.path(if lld { "out.lld.so" } else { "out.bald.so" });
    command.current_dir(t.path("")).args(args).arg("-o").arg(out).output().unwrap()
}

/// Both linkers must accept the link; LLD's acceptance is checked first.
fn assert_both_link(t: &TestDir, args: &[&str]) {
    let reference = link(t, true, args);
    assert!(
        reference.status.success(),
        "reference ld.lld rejected {args:?}: {}",
        String::from_utf8_lossy(&reference.stderr)
    );
    let bald = link(t, false, args);
    assert!(
        bald.status.success(),
        "bald (ld.lld) rejected {args:?}, which LLD 23 links silently: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
}

fn tools() -> bool {
    ["gcc", "g++", "ar"].into_iter().all(available)
}

/// Severity: rejection. Input: compiler-generated.
/// LLD 23 files an archive member's default-versioned definition
/// `vfoo@@V2` (from `.symver vfoo_v2, vfoo@@V2`) under its stem `vfoo` with
/// `hasVersionSuffix` set, and the version-script pass skips such symbols
/// ("versions given by symbol names take precedence"), so a map that lists
/// `vfoo` in both the node it was introduced in and the node of its new
/// default (`V1 { global: vfoo; local: *; }; V2 { global: vfoo; } V1;`, the
/// glibc/alsa-lib style of moving a symbol to a new version) gets no
/// warning, whether or not the member is extracted. bald (F1180's repair)
/// counts the lazy `@@` base as a plain definition in the duplicate
/// assignment check, so while the member stays unextracted it warns
/// "attempt to reassign symbol 'vfoo' of version 'V1' to version 'V2'"
/// (with the member extracted it is silent, as LLD). Under
/// `--fatal-warnings` the shared library link fails.
#[test]
fn lld_lazy_default_versioned_definition_listed_in_two_nodes_is_not_reassigned() {
    if !tools() {
        eprintln!("skipping: gcc/g++/ar missing");
        return;
    }
    let t = TestDir::new();
    object(&t, "main.c", "int used(void) { return 1; }\n");
    let member = object(
        &t,
        "vfoo.c",
        "int vfoo_v1(void) { return 1; }\nint vfoo_v2(void) { return 2; }\n\
         __asm__(\".symver vfoo_v1, vfoo@V1\");\n__asm__(\".symver vfoo_v2, vfoo@@V2\");\n",
    );
    archive(&t, "libvfoo.a", &member);
    std::fs::write(t.path("vfoo.map"), "V1 { global: used; vfoo; local: *; };\nV2 { global: vfoo; } V1;\n").unwrap();
    assert_both_link(&t, &["-shared", "--fatal-warnings", "--version-script", "vfoo.map", "main.o", "libvfoo.a"]);
}

/// Severity: rejection. Input: compiler-generated.
/// A C++ library versions `ns::vers(int)` with `.symver` (`vers_v1` as
/// `_ZN2ns4versEi@V1`, `vers_v2` as `_ZN2ns4versEi@@V2`) and lists the
/// demangled name in both nodes of its map (`V1 { extern "C++" {
/// "ns::vers(int)"; }; local: *; }; V2 { extern "C++" { "ns::vers(int)"; };
/// } V1;`). LLD 23 skips symbols whose names carry a version suffix when it
/// applies `extern "C++"` patterns too, so it links silently. bald's
/// `extern "C++"` check files each `@`-versioned definition under its node
/// and then warns "attempt to reassign symbol 'ns::vers(int)' of version
/// 'V1' to version 'V2'" (the plain-name check, repaired in F1304, does not
/// warn for the same layout written as C). Under `--fatal-warnings` the
/// shared library link fails.
#[test]
fn lld_cxx_symver_definitions_listed_in_two_nodes_are_not_reassigned() {
    if !tools() {
        eprintln!("skipping: gcc/g++/ar missing");
        return;
    }
    let t = TestDir::new();
    object(&t, "main.c", "int used(void) { return 1; }\n");
    object(&t, "vers.cc", CXX_VERSIONED);
    std::fs::write(t.path("vers.map"), CXX_TWO_NODES).unwrap();
    assert_both_link(&t, &["-shared", "--fatal-warnings", "--version-script", "vers.map", "main.o", "vers.o"]);
}

const CXX_VERSIONED: &str = "namespace ns {\nint vers_v1(int x) { return x; }\nint vers_v2(int x) { return x + 1; }\n}\n\
    __asm__(\".symver _ZN2ns7vers_v1Ei, _ZN2ns4versEi@V1\");\n\
    __asm__(\".symver _ZN2ns7vers_v2Ei, _ZN2ns4versEi@@V2\");\n";
const CXX_TWO_NODES: &str = "V1 { global: used; extern \"C++\" { \"ns::vers(int)\"; }; local: *; };\n\
    V2 { global: extern \"C++\" { \"ns::vers(int)\"; }; } V1;\n";

/// Severity: rejection. Input: compiler-generated.
/// ld.lld's `--no-undefined-version` (LLD 23's default) treats lazy archive
/// definitions as present, including for `extern "C++"` patterns, and a
/// `.symver`ed member definition (`_ZN2ns4versEi@V1`, `_ZN2ns4versEi@@V2`)
/// is found under its demangled base `ns::vers(int)`. A C++ shared library
/// whose map names `ns::vers(int)` (here once, in `V2`) and whose versioned
/// implementation sits in an archive member nothing extracts links with
/// LLD. bald demangles the lazy names with their `@V1`/`@@V2` suffix
/// attached, finds no match, and refuses the link: "version script assigns
/// version to undefined symbol `ns::vers(int)` (--no-undefined-version)".
/// The same member linked directly, and the same layout written as C (where
/// the lazy `@@` base is looked up), are accepted.
#[test]
fn lld_cxx_symver_lazy_definition_satisfies_no_undefined_version() {
    if !tools() {
        eprintln!("skipping: gcc/g++/ar missing");
        return;
    }
    let t = TestDir::new();
    object(&t, "main.c", "int used(void) { return 1; }\n");
    let member = object(&t, "vers.cc", CXX_VERSIONED);
    archive(&t, "libvers.a", &member);
    std::fs::write(
        t.path("vers.map"),
        "V1 { global: used; local: *; };\nV2 { global: extern \"C++\" { \"ns::vers(int)\"; }; } V1;\n",
    )
    .unwrap();
    assert_both_link(&t, &["-shared", "--version-script", "vers.map", "main.o", "libvers.a"]);
}
