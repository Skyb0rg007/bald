#![cfg(target_os = "linux")]
//! Round-34 audit of ELF dynamic output and symbol resolution.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-elfdyn-{name}-{}", std::process::id()));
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

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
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

/// `llvm-readelf --dyn-syms` names (with their `@`/`@@` version suffixes).
fn dynsym_names(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[0].strip_suffix(':').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())))
                .then(|| fields[7].to_string())
        })
        .collect();
    names.sort();
    names
}

fn dynsym_address(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(image).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name).then(|| u64::from_str_radix(fields[1], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("missing {name}"))
}

/// Severity: wrong-output (missing export), ld.lld mode.
///
/// Reference: LLD 23 keeps a plain definition `foo` and its
/// `.symver foo,foo@V1` spelling apart when the version script assigns
/// plain `foo` to a *different* version: it exports both `foo@V1` and
/// `foo@@V2` (it merges the two only when the script gives `foo` the same
/// version `V1`, or none). GNU ld 2.42 instead folds `foo` into `foo@V1`
/// whatever the script says, which bald's GNU mode matches.
///
/// Repro: `.globl foo; foo: ret; .symver foo,foo@V1` with the script
/// `V1 {}; V2 { global: foo; };`, `ld.lld -shared`: LLD 23 `.dynsym` =
/// `foo@@V2 foo@V1`; bald as `ld.lld` = `foo@V1` only, so a program that
/// links against the library and calls plain `foo` (which LLD's library
/// resolves to `foo@@V2`) gets "undefined symbol: foo".
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the `compat` loop ("`.symver foo,foo@V` defines foo too. As in GNU ld,
/// a foo that is foo@V's own definition becomes foo@V, whatever the version
/// script says"), which is applied in ld.lld mode too.
#[test]
fn lld_keeps_plain_symver_twin_assigned_to_another_version() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("symver-twin");
    assemble(&dir, "x86_64-linux-gnu", "k", ".text\n.globl foo\n.type foo,@function\nfoo:\n ret\n.symver foo,foo@V1\n");
    std::fs::write(dir.join("k.map"), "V1 {}; V2 { global: foo; };\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "k.o", "--version-script=k.map", "-o", "lld.so"]);
    assert_eq!(dynsym_names(&dir.join("lld.so")), ["foo@@V2", "foo@V1"], "LLD 23 exports both spellings");
    assert_eq!(dynsym_address(&dir.join("lld.so"), "foo@@V2"), dynsym_address(&dir.join("lld.so"), "foo@V1"));
    // GNU ld 2.42 folds plain foo into foo@V1; bald's GNU mode agrees.
    linked(&dir, "ld", &["-shared", "k.o", "--version-script=k.map", "-o", "gnu.so"]);
    assert!(!dynsym_names(&dir.join("gnu.so")).iter().any(|name| name == "foo@@V2"));
}

/// Severity: wrong-output (extra export), ld.lld mode. Same root cause as
/// `lld_keeps_plain_symver_twin_assigned_to_another_version` (A34-ELFDYN-01):
/// bald applies GNU's "foo is foo@V's own definition" fold instead of LLD's
/// `combineVersionedSymbol`, which keys on the *version* the script gives
/// plain `foo`, not on whether the two are the same body.
///
/// Reference: LLD 23, for `foo` (weak or strong, its own body) beside
/// `f1` spelled `foo@V1` with the script `V1 { global: *; };`: plain `foo`
/// becomes `foo@@V1`, which LLD merges with `foo@V1` and drops, exporting
/// `f1@@V1 foo@V1` only.
///
/// Repro: `.weak foo; foo: ret; .globl f1; f1: ret; .symver f1,foo@V1`,
/// `ld.lld -shared --version-script` (`V1 { global: *; };`): LLD 23
/// `.dynsym` = `f1@@V1 foo@V1`; bald as `ld.lld` also exports `foo@@V1`
/// (WEAK, plain foo's body), a second spelling LLD never produces.
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the `compat` loop (folds only when `same_symbol`).
#[test]
fn lld_merges_plain_foo_given_the_symver_version_into_it() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("symver-merge");
    assemble(&dir, "x86_64-linux-gnu", "w", ".text\n.weak foo\nfoo:\n ret\n.globl f1\nf1:\n ret\n.symver f1,foo@V1\n");
    std::fs::write(dir.join("w.map"), "V1 { global: *; };\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "w.o", "--version-script=w.map", "-o", "lld.so"]);
    assert_eq!(dynsym_names(&dir.join("lld.so")), ["f1@@V1", "foo@V1"], "LLD 23 drops the plain foo@@V1");
    assert_eq!(dynsym_address(&dir.join("lld.so"), "f1@@V1"), dynsym_address(&dir.join("lld.so"), "foo@V1"));
}

/// Severity: rejection (valid input refused), ld.lld mode.
///
/// Reference: LLD 23 accepts a plain strong `foo` beside a different
/// strong body `f1` spelled `foo@@V2` (`.symver f1,foo@@V2`) without a
/// duplicate-symbol diagnostic, and exports `foo@@V2` at plain `foo`'s
/// address (GNU ld 2.42 refuses with a multiple-definition error, which
/// bald's GNU mode matches).
///
/// Repro: `.globl foo,f1; foo: ret; f1: nop; ret; .symver f1,foo@@V2`,
/// script `V1 {}; V2 {} V1;`, `ld.lld -shared`: LLD 23 rc 0, `.dynsym`
/// `foo@@V2` (= foo) and `f1`; bald as `ld.lld`: "duplicate symbol:
/// foo@@V2 defined in both a.o and a.o".
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the default-version loop (`lld_duplicates` → `merge_definition` reports
/// the pair as a duplicate).
#[test]
fn lld_accepts_plain_foo_beside_a_different_default_version_body() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("symver-dup");
    assemble(&dir, "x86_64-linux-gnu", "p", ".text\n.globl foo, f1\nfoo:\n ret\nf1:\n nop\n ret\n.symver f1,foo@@V2\n");
    std::fs::write(dir.join("p.map"), "V1 {}; V2 {} V1;\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "p.o", "--version-script=p.map", "-o", "lld.so"]);
    assert_eq!(dynsym_names(&dir.join("lld.so")), ["f1", "foo@@V2"]);
    assert_eq!(dynsym_address(&dir.join("lld.so"), "foo@@V2") + 1, dynsym_address(&dir.join("lld.so"), "f1"));
}

/// Severity: rejection (valid input refused), ld.lld mode.
///
/// Reference: LLD 23 gives every symbol of an archive member named by
/// `--exclude-libs` `VER_NDX_LOCAL` before it parses `name@VER` suffixes,
/// so a `.symver` to a version no script defines is not an error there
/// (it still is for a plain object, or a hidden symbol, as in bald). GNU
/// ld 2.42 refuses both, which bald's GNU mode matches.
///
/// Repro: `.globl ver_alt; ver_alt: ret; .symver ver_alt,ver@@V1` in
/// `libs.a`, `ld.lld -shared libs.a --exclude-libs=ALL -u ver_alt`:
/// LLD 23 rc 0 (nothing exported); bald as `ld.lld`: "libs.a(s.o):
/// version node not found for symbol ver@@V1".
///
/// Offending code: `crates/bald-layout-dyn-scan/src/lib.rs`
/// (`remember_nonexported` records excluded members' versions, then the
/// `shared` "version node not found" check refuses them).
#[test]
fn lld_exclude_libs_members_skip_the_undefined_version_check() {
    if !have("llvm-mc") || !have("ar") {
        return;
    }
    let dir = scratch("exclude-symver");
    assemble(&dir, "x86_64-linux-gnu", "s", ".text\n.globl ver_alt\nver_alt:\n ret\n.symver ver_alt,ver@@V1\n");
    let ar = Command::new("ar").current_dir(&dir).args(["rcs", "libs.a", "s.o"]).output().unwrap();
    assert!(ar.status.success());
    linked(&dir, "ld.lld", &["-shared", "libs.a", "--exclude-libs=ALL", "-u", "ver_alt", "-o", "lld.so"]);
}
