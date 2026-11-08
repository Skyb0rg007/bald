#![cfg(target_os = "linux")]
//! Round-34 (round 2) audit of ELF symbol versioning and export control.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-versions-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// `llvm-readelf --dyn-syms` names (with their `@`/`@@` version suffixes),
/// sorted, without the version-node `ABS` symbols GNU mode adds.
fn dynsym_names(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8
                && fields[0].strip_suffix(':').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                && fields[6] != "ABS")
                .then(|| fields[7].to_string())
        })
        .collect();
    names.sort();
    names
}

const TOOLS: [&str; 2] = ["llvm-mc", "llvm-readelf"];

fn tools() -> bool {
    TOOLS.iter().all(|tool| have(tool))
}

/// Severity: wrong-output (missing export), GNU mode.
///
/// Reference: GNU ld 2.42 does not fold a plain global `foo` into its own
/// `.symver foo,foo@@V3` alias (the assembler keeps both names). The plain
/// name is a second definition, versioned by the script on its own: with
/// `V1 { global: foo; }; V3 {};` GNU exports `foo@@V1` *and* `foo@@V3`
/// (same address). When the script gives plain `foo` V3 or no version, GNU
/// refuses the link ("multiple definition of `foo'", from the `*IND*`
/// default-version alias). LLD 23 folds the pair, as bald's ld.lld mode
/// does. (Different from A34-ELFDYN-02, which is two different bodies.)
///
/// Repro: `.globl foo; foo: ret; .symver foo,foo@@V3`, `ld -shared
/// --version-script` (`V1 { global: foo; }; V3 {};`): GNU ld 2.42 `.dynsym`
/// = `foo@@V1 foo@@V3`; bald as `ld` = `foo@@V3` only, so programs linked
/// against the GNU library that bound `foo@V1` fail to load against bald's.
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the default-version loop ("A plain definition that is the versioned
/// symbol itself folds into it, as in lld": `same_symbol` folds in GNU mode).
#[test]
fn gnu_plain_name_beside_its_own_default_version_alias_keeps_its_script_version() {
    if !tools() {
        return;
    }
    let dir = scratch("own-default");
    assemble(&dir, "a", ".text\n.globl foo\n.type foo,@function\nfoo:\n ret\n.symver foo,foo@@V3\n");
    std::fs::write(dir.join("v1.map"), "V1 { global: foo; }; V3 {};\n").unwrap();
    linked(&dir, "ld", &["-shared", "a.o", "--version-script=v1.map", "-o", "a.so"]);
    assert_eq!(dynsym_names(&dir.join("a.so")), ["foo@@V1", "foo@@V3"], "GNU ld 2.42 exports both spellings");
    // With plain foo in V3 itself, GNU ld 2.42 refuses the pair.
    std::fs::write(dir.join("v3.map"), "V3 { global: foo; };\n").unwrap();
    let out = link(&dir, "ld", &["-shared", "a.o", "--version-script=v3.map", "-o", "b.so"]);
    assert!(!out.status.success(), "GNU ld 2.42: multiple definition of `foo'");
}

/// Severity: wrong-output (version requirement dropped), GNU mode.
///
/// Reference: GNU ld 2.42 refuses a weak undefined `name@VER` reference
/// that no input provides ("no symbol version section for versioned symbol
/// `qux@V3'"), in executables (`-no-pie` and `-pie`) and shared libraries
/// alike; LLD 23 reports "undefined symbol: qux@V3". bald refuses it for
/// `-pie` and `-shared`, but a non-PIE executable linked against a library
/// with an *unversioned* `qux` imports plain `qux` (WEAK, no version) and a
/// `JUMP_SLOT` against it, so the loader binds the call to whatever `qux`
/// it finds, ignoring the requested `V3`.
///
/// Repro: `.weak q; .symver q,qux@V3; call q@PLT` linked `ld m.o l.so`
/// where `l.so` exports plain `qux`: GNU ld rc 1; bald as `ld` rc 0 with
/// `.dynsym` `qux` (no version).
///
/// Offending code: the GNU-mode non-PIE weak-undefined import path
/// (`crates/bald-layout-dyn-inputs/src/weak.rs`, which keeps weak `name@VER`
/// candidates only when they are `Dynamic`, and
/// `crates/bald-layout-dyn-imports/src/lib.rs`, whose `WeakUndef` import
/// arm imports the stem name without the version check).
#[test]
fn gnu_non_pie_weak_versioned_reference_without_the_version_is_refused() {
    if !tools() {
        return;
    }
    let dir = scratch("weak-versioned-ref");
    assemble(&dir, "l", ".text\n.globl qux\n.type qux,@function\nqux:\n ret\n");
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "-o", "l.so"]);
    assemble(&dir, "m", ".text\n.globl _start\n_start:\n call q@PLT\n ret\n.weak q\n.symver q,qux@V3\n");
    // -pie is already refused, as GNU ld refuses it.
    assert!(!link(&dir, "ld", &["-pie", "m.o", "l.so", "-o", "m.pie"]).status.success());
    let out = link(&dir, "ld", &["m.o", "l.so", "-o", "m.exe"]);
    if out.status.success() {
        let names = dynsym_names(&dir.join("m.exe"));
        panic!("GNU ld 2.42 refuses the unprovided qux@V3; bald linked it, importing {names:?}");
    }
}

/// Severity: wrong-output (extra export that interposes), GNU mode.
///
/// Reference: GNU ld 2.42 exports an executable's versioned definition
/// only when a shared library defines (or references) that same symbol
/// name. A library's *default* version `baz@@V3` is entered as `baz` (and
/// `baz@@V3`), so an executable's non-default `baz@V3` does not match it
/// and stays out of `.dynsym` (an exact `baz@V1`, or `baz@@V3`, is
/// exported). LLD 23 does export it, as bald's ld.lld mode does. glibc
/// binds versioned lookups to hidden executable symbols, so bald's export
/// makes the library's own `baz@V3` binding resolve to the executable.
///
/// Repro: `l.so` defines `baz@V1` and `baz@@V3`; `m.o` defines `d` spelled
/// `baz@V3`; `ld m.o l.so`: GNU ld 2.42 `.dynsym` has no `baz`; bald as
/// `ld` exports `baz@V3` with a `V3` verdef. Conversely, with `l2.so`
/// defining only the non-default `qux@V3` (and `qux@V1`), an executable's
/// `qux@@V3` is exported by GNU ld 2.42 and not by bald (LLD-like in both
/// directions).
///
/// Offending code: the GNU-mode "definition overrides a shared library's"
/// export rule (`crates/bald-layout-dyn-scan` / resolution's DSO-overridden
/// flag), which matches `name@VER` against the library's default version.
#[test]
fn gnu_executable_version_overrides_match_library_versions_the_gnu_way() {
    if !tools() {
        return;
    }
    let dir = scratch("exe-nondefault");
    assemble(&dir, "l", ".text\n.globl b1,b2\nb1:\n ret\nb2:\n ret\n.symver b1,baz@V1\n.symver b2,baz@@V3\n");
    std::fs::write(dir.join("l.map"), "V1 {}; V3 {};\n").unwrap();
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "--version-script=l.map", "-o", "l.so"]);
    assemble(&dir, "m", ".text\n.globl _start, d\n_start:\n ret\nd:\n ret\n.symver d,baz@V3\n");
    linked(&dir, "ld", &["m.o", "l.so", "-o", "m.exe"]);
    assert!(dynsym_names(&dir.join("m.exe")).is_empty(), "GNU ld 2.42 exports nothing");
    // An exact match of the library's non-default version is exported.
    assemble(&dir, "m1", ".text\n.globl _start, d\n_start:\n ret\nd:\n ret\n.symver d,baz@V1\n");
    linked(&dir, "ld", &["m1.o", "l.so", "-o", "m1.exe"]);
    assert_eq!(dynsym_names(&dir.join("m1.exe")), ["baz@V1"]);
    // The converse: an executable's default `qux@@V3` does override the
    // library's non-default `qux@V3` (GNU looks `qux@@V3` up as `qux@V3`
    // too), so GNU ld 2.42 exports it; bald exports nothing.
    assemble(&dir, "l2", ".text\n.globl q1,q3\nq1:\n ret\nq3:\n ret\n.symver q1,qux@V1\n.symver q3,qux@V3\n");
    linked(&dir, "ld", &["-shared", "l2.o", "-soname", "l2.so", "--version-script=l.map", "-o", "l2.so"]);
    assemble(&dir, "m2", ".text\n.globl _start, d\n_start:\n ret\nd:\n ret\n.symver d,qux@@V3\n");
    linked(&dir, "ld", &["m2.o", "l2.so", "-o", "m2.exe"]);
    assert_eq!(dynsym_names(&dir.join("m2.exe")), ["qux@@V3"], "GNU ld 2.42 exports the overriding default");
}
