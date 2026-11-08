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

/// Severity: wrong-output (missing export that interposes), ld.lld mode.
///
/// Reference: LLD 23 `redirectSymbols` combines a shared library's
/// non-default `dat@V1` with the output's own `dat` when the version script
/// declares `V1` and that `dat` carries version `V1` (here from
/// `.symver dat_d,dat@@V1`): the shared symbol resolves into the defined
/// one, which marks it `exportDynamic`, so even a non-`-E` executable
/// exports `dat@@V1`. Without a version script (no `V1` node) LLD exports
/// nothing, as bald does.
///
/// Repro: `l.so` defines `dat@V1`; `m.o` defines `dat_d` spelled
/// `dat@@V1`; `ld.lld m.o l.so --version-script` (`V1 { global: _start; };`
/// or `V1 { global: _start; local: *; };`): LLD 23 `.dynsym` has `dat@@V1`;
/// bald as `ld.lld` has none. (Related to A34-LTO-10, which is the same LLD
/// combine for a *defined* `foo@V2`; here the `@V1` spelling is a shared
/// library's.)
///
/// Offending code: ld.lld-mode version redirection
/// (`crates/bald-resolve-symver/src/lib.rs` `fold_versions` combines only
/// object-defined spellings; the shared-library side
/// (`bald-layout-dyn-scan` export of DSO-overridden definitions) never sees
/// `dat@V1` as the same symbol).
#[test]
fn lld_executable_default_version_absorbs_a_library_nondefault_spelling() {
    if !tools() {
        return;
    }
    let dir = scratch("lld-redirect-shared");
    assemble(&dir, "l", ".text\n.globl dat_v1, other\ndat_v1:\n ret\nother:\n ret\n.symver dat_v1,dat@V1\n");
    std::fs::write(dir.join("l.map"), "V1 {}; V3 { global: other; };\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "l.o", "-soname", "l.so", "--version-script=l.map", "-o", "l.so"]);
    assemble(&dir, "m", ".text\n.globl _start, dat_d\n_start:\n ret\ndat_d:\n ret\n.symver dat_d,dat@@V1\n");
    // Without a version script there is no V1 node to redirect through.
    linked(&dir, "ld.lld", &["m.o", "l.so", "-o", "plain.exe"]);
    assert!(dynsym_names(&dir.join("plain.exe")).is_empty());
    std::fs::write(dir.join("m.map"), "V1 { global: _start; };\n").unwrap();
    linked(&dir, "ld.lld", &["m.o", "l.so", "--version-script=m.map", "-o", "m.exe"]);
    assert_eq!(dynsym_names(&dir.join("m.exe")), ["dat@@V1"], "LLD 23 exports the redirected definition");
}

/// Severity: wrong-output (missing export), GNU mode.
///
/// Reference: GNU ld 2.42 `_bfd_elf_link_assign_sym_version` hides an
/// explicitly versioned `name@V1` matched by `V1`'s `local:` patterns only
/// when it is already dynamic *and* `--export-dynamic` is off. In an
/// executable linked with `-E`, an exe definition `dat@V1` that overrides a
/// shared library's `dat@V1` is dynamic from the start, so `local: *` in
/// `V1` does not hide it and GNU exports `dat@V1`. bald hides it (it keeps
/// the `-E` exemption for `-shared`, where it exports `dat@V1` as GNU does).
///
/// Repro: `l.so` defines `dat@V1`; `m.o` defines `dat_d` spelled `dat@V1`;
/// `ld -E m.o l.so --version-script` (`V1 { global: _start; local: *; };`):
/// GNU ld 2.42 `.dynsym` = `_start@@V1 dat@V1`; bald as `ld` = `_start@@V1`.
///
/// Offending code: GNU-mode version-script classification of explicitly
/// versioned definitions in executables
/// (`crates/bald-layout-dyn-scan/src/lib.rs`, the `!lld_exports &&
/// symver.is_some() && !shared` arm uses `classify_full`, which applies the
/// node's `local:` patterns without GNU's `export_dynamic` exemption).
#[test]
fn gnu_export_dynamic_keeps_a_versioned_override_matched_by_its_node_locals() {
    if !tools() {
        return;
    }
    let dir = scratch("gnu-e-local");
    assemble(&dir, "l", ".text\n.globl dat_v1, other\ndat_v1:\n ret\nother:\n ret\n.symver dat_v1,dat@V1\n");
    std::fs::write(dir.join("l.map"), "V1 {}; V3 { global: other; };\n").unwrap();
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "--version-script=l.map", "-o", "l.so"]);
    assemble(&dir, "m", ".text\n.globl _start, dat_d\n_start:\n ret\ndat_d:\n ret\n.symver dat_d,dat@V1\n");
    std::fs::write(dir.join("m.map"), "V1 { global: _start; local: *; };\n").unwrap();
    // -shared -E already keeps it, as GNU ld does.
    linked(&dir, "ld", &["-shared", "-E", "m.o", "l.so", "--version-script=m.map", "-o", "m.so"]);
    assert_eq!(dynsym_names(&dir.join("m.so")), ["_start@@V1", "dat@V1"]);
    linked(&dir, "ld", &["-E", "m.o", "l.so", "--version-script=m.map", "-o", "m.exe"]);
    assert_eq!(dynsym_names(&dir.join("m.exe")), ["_start@@V1", "dat@V1"], "GNU ld 2.42 keeps dat@V1 under -E");
}

/// `llvm-readelf -V` version-definition names (empty when there is no
/// `.gnu.version_d`).
fn verdef_names(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-readelf").args(["-V", "-W"]).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(defs) = text.split("Version definition section").nth(1) else {
        return Vec::new();
    };
    let defs = defs.split("Version needs section").next().unwrap();
    defs.lines().filter_map(|line| line.split("Name: ").nth(1)).map(|name| name.trim().to_string()).collect()
}

/// Severity: wrong-output (spurious `.gnu.version_d`, low), GNU mode.
///
/// Reference: GNU ld 2.42 creates version definitions in an executable
/// only for versions some exported symbol (or a version script) uses: a
/// `.symver q,qux@V2` definition that stays out of `.dynsym` (hidden, or not
/// named by `--dynamic-list` / `--export-dynamic-symbol`) adds no verdef,
/// and with no other version there is no `.gnu.version_d` at all. LLD 23
/// agrees, as does bald's ld.lld mode.
///
/// Repro: `.globl _start, q, other; .hidden q; ... .symver q,qux@V2`,
/// `ld -E m.o l.so`: GNU ld 2.42 has no `.gnu.version_d`; bald as `ld`
/// writes one with `m.exe` (BASE) and `V2` (also with a non-hidden `q` and
/// `--dynamic-list={ other; }` or `--export-dynamic-symbol=other`).
///
/// Offending code: `crates/bald-layout-dyn-scan/src/lib.rs`
/// `remember_nonexported` (records non-exported `name@VER` versions into
/// `explicit_ver`, which then drive verdef creation, for executables too).
#[test]
fn gnu_executable_unexported_versioned_definition_adds_no_verdef() {
    if !tools() {
        return;
    }
    let dir = scratch("unexported-verdef");
    assemble(&dir, "l", ".text\n.globl ext\next:\n ret\n");
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "-o", "l.so"]);
    let source =
        ".text\n.globl _start, q, other\n.hidden q\n_start:\n call ext@PLT\nq:\n ret\nother:\n ret\n.symver q,qux@V2\n";
    assemble(&dir, "m", source);
    linked(&dir, "ld", &["-E", "m.o", "l.so", "-o", "m.exe"]);
    assert!(!dynsym_names(&dir.join("m.exe")).iter().any(|name| name.starts_with("qux")));
    assert_eq!(verdef_names(&dir.join("m.exe")), Vec::<String>::new(), "GNU ld 2.42 writes no version definitions");
}

/// Severity: wrong-output (extra export), GNU mode.
///
/// Reference: GNU ld 2.42 hides a plain `foo` that the version script
/// names under `V1` when a different `foo@V1` exists (it does not export
/// `foo@@V1` beside `foo@V1`); bald does this for an object's plain `foo`,
/// but not when plain `foo` comes from `--defsym foo=bar`.
///
/// Repro: `.globl bar, foo_v1; bar: nop; ret; foo_v1: nop; nop; ret;
/// .symver foo_v1,foo@V1`, script `V1 { global: foo; bar; local: *; };`,
/// `ld -shared --defsym=foo=bar`: GNU ld 2.42 `.dynsym` = `bar@@V1 foo@V1`;
/// bald as `ld` adds `foo@@V1`.
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the `compat` loop: the "script lists foo by name under V, ld hides it"
/// branch is skipped because the `--defsym` plain name is still
/// `RANK_UNDEF` there (`explicit_names` are handled only in the default
/// loop).
#[test]
fn gnu_defsym_plain_name_beside_a_nondefault_twin_is_hidden() {
    if !tools() {
        return;
    }
    let dir = scratch("gnu-defsym-twin");
    assemble(
        &dir,
        "b",
        ".text\n.globl bar, foo_v1\nbar:\n nop\n ret\nfoo_v1:\n nop\n nop\n ret\n.symver foo_v1,foo@V1\n",
    );
    std::fs::write(dir.join("v.map"), "V1 { global: foo; bar; local: *; };\n").unwrap();
    linked(&dir, "ld", &["-shared", "b.o", "--version-script=v.map", "--defsym=foo=bar", "-o", "b.so"]);
    assert_eq!(dynsym_names(&dir.join("b.so")), ["bar@@V1", "foo@V1"], "GNU ld 2.42 hides the defsym foo");
}

/// Severity: wrong-output (missing export), ld.lld mode. Same mechanism as
/// `gnu_defsym_plain_name_beside_a_nondefault_twin_is_hidden`
/// (A34-VERSIONS-07): the `--defsym` plain name beside `foo@V1`.
///
/// Reference: LLD 23 assigns `--defsym foo=...` after combining `foo@V1`
/// with the script's `foo` (V1), so the defsym body is exported as
/// `foo@@V1` beside `foo@V1`, both when an object also defines plain `foo`
/// (`--defsym=foo=bar`) and for an absolute `--defsym=foo=0x1234`.
///
/// Repro: `.globl foo, bar, foo_v1; foo: ret; bar: nop; ret; foo_v1: ...;
/// .symver foo_v1,foo@V1`, script `V1 { global: foo; bar; local: *; };`,
/// `ld.lld -shared --defsym=foo=bar`: LLD 23 `.dynsym` = `bar@@V1 foo@@V1
/// foo@V1`; bald as `ld.lld` = `bar@@V1 foo@V1`.
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the `compat` loop's ld.lld fold (`bound == version`) runs on the object's
/// plain `foo` and the later defsym never gets its own `foo@@V1`.
#[test]
fn lld_defsym_plain_name_beside_a_nondefault_twin_is_exported() {
    if !tools() {
        return;
    }
    let dir = scratch("lld-defsym-twin");
    let source = ".text\n.globl foo, bar, foo_v1\nfoo:\n ret\nbar:\n nop\n ret\nfoo_v1:\n nop\n nop\n ret\n.symver foo_v1,foo@V1\n";
    assemble(&dir, "a", source);
    std::fs::write(dir.join("v.map"), "V1 { global: foo; bar; local: *; };\n").unwrap();
    linked(&dir, "ld.lld", &["-shared", "a.o", "--version-script=v.map", "--defsym=foo=bar", "-o", "a.so"]);
    assert_eq!(dynsym_names(&dir.join("a.so")), ["bar@@V1", "foo@@V1", "foo@V1"], "LLD 23 exports the defsym");
}

/// Severity: wrong-output (reference bound to the wrong definition), GNU
/// mode.
///
/// Reference: GNU ld 2.42 enters a shared library's *default* version
/// `foo@@V1` under plain `foo` (with `foo@V1` an alias of it). When the
/// output's own plain `foo` overrides that library definition, a
/// `foo@V1` reference follows the override and binds to the output's
/// `foo`: an executable calls its own `foo` directly and imports nothing,
/// a `-shared` output uses `JUMP_SLOT foo`. (With only a *non-default*
/// `foo@V1` in the library, GNU does import `foo@V1`, as bald does.) bald
/// imports `foo@V1` from the library, so the call runs the library's body.
///
/// Repro: `l.so` exports `foo@@V1` (`V1 { global: foo; };`); `m.o`:
/// `_start: call foo@PLT; foo: ret; call q@PLT; .symver q,foo@V1`;
/// `ld m.o l.so`: GNU ld 2.42 `.dynsym` = `foo`, the second call targets
/// `foo` itself; bald as `ld` also imports `foo@V1` (`JUMP_SLOT foo@V1`).
///
/// Offending code: `crates/bald-resolve-symver/src/lib.rs` `fold_versions`,
/// the final versioned-reference loop ("A regular unversioned definition
/// ... cannot answer a pinned GNU version request" `continue`s without
/// checking whether the plain definition overrode the library's default
/// `foo@@V1`).
#[test]
fn gnu_versioned_reference_follows_a_plain_override_of_the_library_default() {
    if !tools() {
        return;
    }
    let dir = scratch("override-default-ref");
    assemble(&dir, "l", ".text\n.globl foo\nfoo:\n ret\n");
    std::fs::write(dir.join("l.map"), "V1 { global: foo; }; V2 {};\n").unwrap();
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "--version-script=l.map", "-o", "l.so"]);
    let source = ".text\n.globl _start\n_start:\n call foo@PLT\n.globl foo\nfoo:\n ret\n.globl q\n.symver q,foo@V1\n call q@PLT\n";
    assemble(&dir, "m", source);
    linked(&dir, "ld", &["m.o", "l.so", "-o", "m.exe"]);
    assert_eq!(dynsym_names(&dir.join("m.exe")), ["foo"], "GNU ld 2.42 binds foo@V1 to the executable's foo");
}

/// Severity: accepts-invalid (exports a symbol at a PLT stub), GNU mode.
///
/// Reference: GNU ld 2.42 refuses `--defsym bar=baz` in `-shared` when
/// `baz` is defined only by a shared library ("unresolvable symbol `baz'
/// referenced in expression"); LLD 23 refuses it too ("symbol not found:
/// baz"), and bald refuses it in both modes unless the output happens to
/// call `baz` through its PLT. Then bald's GNU mode takes the
/// (non-canonical, preemptible-call) PLT stub as `baz`'s link-time
/// address and exports `bar` there, even typed `OBJECT` when `baz` is a
/// library data object, so a consumer reading `bar` reads code bytes.
/// (In an executable the PLT entry is canonical and GNU accepts, as bald
/// does.)
///
/// Repro: `l.so` defines data `baz`; `c.o`: `f: call baz@PLT; ret`;
/// `ld -shared c.o l.so --defsym=bar=baz`: GNU ld rc 1; bald as `ld` rc 0,
/// `.dynsym` `bar OBJECT` at the `.plt` entry for `baz`.
///
/// Offending code: GNU-mode `--defsym` alias evaluation of a
/// `Definition::Dynamic` target (the "has no link-time address" check is
/// bypassed once the target has a PLT slot, also in `-shared`).
#[test]
fn gnu_shared_defsym_to_a_library_symbol_is_refused_even_with_a_plt_slot() {
    if !tools() {
        return;
    }
    let dir = scratch("defsym-dso-plt");
    assemble(&dir, "l", ".data\n.globl baz\n.type baz,@object\n.size baz,8\nbaz:\n .quad 7\n");
    linked(&dir, "ld", &["-shared", "l.o", "-soname", "l.so", "-o", "l.so"]);
    assemble(&dir, "b", ".text\n.globl f\nf:\n movq baz@GOTPCREL(%rip), %rax\n ret\n");
    // Without a PLT slot bald already refuses, as GNU ld does.
    assert!(!link(&dir, "ld", &["-shared", "b.o", "l.so", "--defsym=bar=baz", "-o", "b.so"]).status.success());
    assemble(&dir, "c", ".text\n.globl f\nf:\n call baz@PLT\n ret\n");
    let out = link(&dir, "ld", &["-shared", "c.o", "l.so", "--defsym=bar=baz", "-o", "c.so"]);
    assert!(!out.status.success(), "GNU ld 2.42: unresolvable symbol `baz' referenced in expression");
}
