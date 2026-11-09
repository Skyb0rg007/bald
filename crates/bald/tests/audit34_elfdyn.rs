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

/// `llvm-readelf -r` dynamic relocation types and symbols of `image`.
fn dyn_relocs(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-readelf").args(["-r", "-W"]).arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 3 && fields[2].starts_with("R_")).then(|| {
                let symbol = fields.get(4).filter(|name| !name.starts_with('+')).copied().unwrap_or("");
                format!("{} {symbol}", fields[2]).trim_end().to_string()
            })
        })
        .collect()
}

/// Severity: wrong-output (dynamic relocations / missed GOT relaxation),
/// GNU mode, x86-64 and i386.
///
/// Reference: GNU ld 2.42's x86 back ends treat a shared library's own
/// protected function as local for GOT references (only absolute data
/// words naming it stay symbolic, the F1404 rule): `mov f@GOTPCREL(%rip)`
/// (`R_X86_64_REX_GOTPCRELX`) is relaxed to `lea f(%rip)`, `call/jmp
/// *f@GOTPCREL(%rip)` to direct branches, and a non-relaxable `add
/// f@GOTPCREL(%rip)` gets a GOT slot with `R_X86_64_RELATIVE`; i386 `mov
/// f@GOT(%ebx)` becomes `lea f@GOTOFF`. No `GLOB_DAT f` is emitted. (On
/// AArch64 GNU ld does keep `R_AARCH64_GLOB_DAT f`, which bald matches.)
///
/// Repro: `.globl f; .protected f; .type f,@function; f: ret; g: mov
/// f@GOTPCREL(%rip),%rax; add f@GOTPCREL(%rip),%rax`, `ld -shared`: GNU
/// ld 2.42 `.rela.dyn` = one `R_X86_64_RELATIVE`, `g` starts with `lea`;
/// bald as `ld`: `R_X86_64_GLOB_DAT f`, every access left as a GOT load.
///
/// Offending code: `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (GNU mode reports a protected
/// FUNC/OBJECT preemptible on every target, so the x86-64/i386 GOT scan
/// keeps the slot symbolic and skips GOTPCRELX relaxation).
#[test]
fn gnu_x86_got_references_to_a_protected_function_bind_locally() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("protected-got");
    assemble(
        &dir,
        "x86_64-linux-gnu",
        "p",
        ".text\n.globl f\n.protected f\n.type f,@function\nf:\n ret\n.globl g\n.type g,@function\ng:\n mov f@GOTPCREL(%rip), %rax\n add f@GOTPCREL(%rip), %rax\n ret\n",
    );
    linked(&dir, "ld", &["-shared", "p.o", "-o", "p.so"]);
    assert_eq!(dyn_relocs(&dir.join("p.so")), ["R_X86_64_RELATIVE"], "GNU ld 2.42 binds the GOT slot locally");
    let image = std::fs::read(dir.join("p.so")).unwrap();
    assert!(
        image.windows(4).any(|bytes| bytes == [0xc3, 0x48, 0x8d, 0x05]),
        "protected-function mov GOTPCRELX must retain GNU's LEA relaxation"
    );
    assemble(
        &dir,
        "i386-linux-gnu",
        "q",
        ".text\n.globl f\n.protected f\n.type f,@function\nf:\n ret\n.globl g\n.type g,@function\ng:\n movl f@GOT(%ebx), %eax\n ret\n",
    );
    linked(&dir, "ld", &["-m", "elf_i386", "-shared", "q.o", "-o", "q.so"]);
    assert!(dyn_relocs(&dir.join("q.so")).is_empty(), "GNU ld 2.42 relaxes the i386 GOT load to GOTOFF");
}

/// Severity: accepts-invalid (missing diagnostic), ld.lld mode.
///
/// Reference: LLD 23 (default `--no-undefined-version`) accepts a version
/// script name that only an unextracted archive member defines (the
/// symbol is still lazy), but once a shared library defines the name the
/// symbol is `Shared`, and `version script assignment of 'global' to
/// symbol 'c' failed: symbol not defined` is an error, whatever the
/// archive holds.
///
/// Repro: `libd.so` defining `c`; `liblz.a(lz.o)` defining `c`; `u.o`
/// calling `c@PLT`; script `{ global: c; };`. `ld.lld -shared u.o libd.so
/// liblz.a --version-script=g.map`: LLD 23 rc 1 (error above); bald as
/// `ld.lld` rc 0. Without `liblz.a` bald refuses as LLD does.
///
/// Offending code: `crates/bald-layout-version-checks/src/lib.rs` `check`
/// (`has`/`plain` accept any `lazy_definition` hit, even when the live
/// global resolved to `Definition::Dynamic`).
#[test]
fn lld_version_script_name_bound_to_a_shared_library_is_undefined_despite_an_archive() {
    if !have("llvm-mc") || !have("ar") {
        return;
    }
    let dir = scratch("lazy-undefined-version");
    assemble(&dir, "x86_64-linux-gnu", "d", ".text\n.globl c\n.type c,@function\nc:\n ret\n");
    assemble(&dir, "x86_64-linux-gnu", "lz", ".text\n.globl c\n.type c,@function\nc:\n ret\n");
    assemble(&dir, "x86_64-linux-gnu", "u", ".text\n.globl x\nx:\n call c@PLT\n");
    linked(&dir, "ld.lld", &["-shared", "d.o", "-soname", "libd.so", "-o", "libd.so"]);
    let ar = Command::new("ar").current_dir(&dir).args(["rcs", "liblz.a", "lz.o"]).output().unwrap();
    assert!(ar.status.success());
    std::fs::write(dir.join("g.map"), "{ global: c; };\n").unwrap();
    let without = link(&dir, "ld.lld", &["-shared", "u.o", "libd.so", "--version-script=g.map", "-o", "a.so"]);
    assert!(!without.status.success(), "control: refused like LLD 23 without the archive");
    let with = link(&dir, "ld.lld", &["-shared", "u.o", "libd.so", "liblz.a", "--version-script=g.map", "-o", "b.so"]);
    assert!(!with.status.success(), "LLD 23 still refuses: `c` is a shared-library symbol");
}

/// Severity: rejection (valid input refused), GNU mode, i386.
///
/// Reference: GNU ld 2.42 (`elf_i386_relocate_section`) refuses
/// `R_386_GOTOFF` in a shared library only against an *undefined* symbol
/// or a protected function; against the library's own default-visibility
/// definition (preemptible, exported) it links and binds the reference to
/// that definition, `sym - GOT`, with no dynamic record. LLD 23 refuses
/// ("relocation R_386_GOTOFF cannot be used against symbol 'd'"), which
/// bald's ld.lld mode matches.
///
/// Repro: `.globl d; .data; d: .long 1; .text; f: leal d@GOTOFF(%ebx),%eax`,
/// `ld -m elf_i386 -shared`: GNU ld 2.42 rc 0 (`lea 0x0(%ebx)`, `d`
/// exported); bald as `ld`: "R_386_GOTOFF against `d` cannot bind to a
/// preemptible symbol in a shared library". Hand-written PIC assembly
/// addressing its own (exported) tables `@GOTOFF` is common on i386.
///
/// The same arm also refuses `e@GOTOFF` against an undefined weak `e` in
/// a `-pie` link that has any shared library ("cannot bind directly to a
/// loader-bound weak symbol"), which GNU ld 2.42 links: one rule (GNU's
/// GOTOFF is always the link-time value) covers both.
///
/// Offending code: `crates/bald-reloc-scan-i386/src/lib.rs` (`R_386_PC16 |
/// R_386_PC8 | R_386_GOTOFF => out.pc_relative(..)`, whose preemptible
/// check is `crates/bald-reloc-scan-loop/src/lib.rs` `pic_error`).
#[test]
fn gnu_i386_gotoff_to_an_exported_definition_links_in_a_shared_library() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("i386-gotoff");
    assemble(
        &dir,
        "i386-linux-gnu",
        "g",
        ".globl d\n.type d,@object\n.data\nd: .long 1\n.text\n.globl f\nf:\n leal d@GOTOFF(%ebx), %eax\n ret\n",
    );
    linked(&dir, "ld", &["-m", "elf_i386", "-shared", "g.o", "-o", "g.so"]);
    assert!(dyn_relocs(&dir.join("g.so")).is_empty());
    let lld = link(&dir, "ld.lld", &["-m", "elf_i386", "-shared", "g.o", "-o", "l.so"]);
    assert!(!lld.status.success(), "LLD 23 refuses; bald's ld.lld mode agrees");
    // The same GOTOFF arm refuses an undefined weak in a PIE once any
    // shared library is linked ("cannot bind directly to a loader-bound
    // weak symbol"); GNU ld 2.42 links it (`-pie ge.o libso.so`).
    assemble(&dir, "i386-linux-gnu", "so", ".globl o\no:\n ret\n");
    linked(&dir, "ld", &["-m", "elf_i386", "-shared", "so.o", "-o", "libso.so"]);
    assemble(
        &dir,
        "i386-linux-gnu",
        "ge",
        ".weak e\n.text\n.globl _start\n_start:\n leal e@GOTOFF(%ebx), %eax\n ret\n",
    );
    linked(&dir, "ld", &["-m", "elf_i386", "-pie", "ge.o", "libso.so", "-o", "ge"]);
}

/// `(st_size, type, bind)` of `name` in `image`'s `.dynsym`.
fn dynsym_entry(image: &Path, name: &str) -> Option<(String, String, String)> {
    let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() >= 8 && fields[7] == name)
            .then(|| (fields[2].to_string(), fields[3].to_string(), fields[4].to_string()))
    })
}

/// Severity: wrong-output (exported symbol type/size), GNU mode.
///
/// Reference: GNU ld 2.42 (`elf_link_add_object_symbols` /
/// `_bfd_elf_merge_symbol`): when a regular definition overrides a shared
/// library's definition read *earlier*, a size-0 regular definition keeps
/// the library's `st_size`, and a *weak* regular definition keeps the
/// library's symbol type. bald exports the regular definition's own type
/// and size.
///
/// Repro: `libdb.so` defining `b` as an 8-byte `OBJECT`; `rb.o` with
/// `.weak b; .type b,@function; .size b,0; b: ret`. `ld -shared libdb.so
/// rb.o`: GNU ld 2.42 exports `b` as `8 OBJECT WEAK` (with `.globl b`:
/// `8 FUNC GLOBAL`); bald as `ld`: `0 FUNC WEAK` (`0 FUNC GLOBAL`). An
/// executable that copy-relocates `b` against the library copies 8 bytes
/// for GNU's and none for bald's. With the library *after* the object the
/// two agree.
///
/// Offending code: `crates/bald-output-dyn-symbols/src/lib.rs` (the
/// `Definition::Section` arm takes `st_size`/`st_info` from the winning
/// object symbol only; resolution keeps no record of the overridden
/// library definition's type and size).
#[test]
fn gnu_regular_definition_over_an_earlier_library_keeps_its_type_and_size() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("dso-type-size");
    assemble(&dir, "x86_64-linux-gnu", "db", ".globl b\n.type b,@object\n.size b,8\n.data\nb: .quad 1\n");
    linked(&dir, "ld", &["-shared", "db.o", "-soname", "libdb.so", "-o", "libdb.so"]);
    assemble(&dir, "x86_64-linux-gnu", "rw", ".weak b\n.type b,@function\n.size b,0\n.text\nb: ret\n");
    assemble(&dir, "x86_64-linux-gnu", "rg", ".globl b\n.type b,@function\n.size b,0\n.text\nb: ret\n");
    linked(&dir, "ld", &["-shared", "libdb.so", "rw.o", "-o", "w.so"]);
    linked(&dir, "ld", &["-shared", "libdb.so", "rg.o", "-o", "g.so"]);
    let entry = |size: &str, kind: &str, bind: &str| Some((size.to_string(), kind.to_string(), bind.to_string()));
    assert_eq!(dynsym_entry(&dir.join("w.so"), "b"), entry("8", "OBJECT", "WEAK"));
    assert_eq!(dynsym_entry(&dir.join("g.so"), "b"), entry("8", "FUNC", "GLOBAL"));
}
