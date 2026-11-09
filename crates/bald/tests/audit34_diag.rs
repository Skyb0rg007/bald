#![cfg(target_os = "linux")]
//! Round-34 audit of ELF accept/reject/warn decisions (DIAG): exit status,
//! whether an output is written, and whether a warning of a given kind is
//! emitted, against GNU ld 2.42 and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-diag-{name}-{}", std::process::id()));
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

/// Assemble x86-64 `source`, marking the stack non-executable as GNU as
/// does by default (so no "missing .note.GNU-stack" warning interferes).
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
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

fn assert_links(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(dir.join("out").exists(), "bald as {flavor} {args:?} wrote no output");
}

fn assert_fails(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(
        !out.status.success(),
        "bald as {flavor} {args:?} succeeded; the reference linker fails it. stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const START_STACK: &str = ".globl _start\n_start: ret\n";

/// Severity: rejection (GNU mode).
/// Reference: GNU ld's `-w`/`--no-warnings` is documented as "Do not display
/// any warning or error messages ... This option can be used when it is
/// known that the output binary will not work, but there is still a need to
/// create it." GNU ld 2.42 (and 2.44) exit 0 and write the output for the
/// non-fatal errors it suppresses: an undefined reference, a multiple
/// definition, a DSO's undefined reference, `-z text` with a text
/// relocation. (LLD's `-w` silences warnings only; ld.lld mode is right.)
/// Repro: `printf '.globl _start\n_start: call foo\n' | as -o a.o; ld a.o -w -o x; echo $?`
/// → GNU ld 0 (x written); bald 1 "undefined symbol: foo", no output.
/// Offending code: `-w` only sets the warning filter (`bald-args-parse-*`
/// `"--no-warnings" | "-w"`); error reporting in `bald-elf-diagnostics` /
/// the resolve-time undefined and duplicate checks ignores it.
#[test]
fn gnu_no_warnings_writes_the_output_through_an_undefined_reference() {
    let dir = scratch("no-warnings");
    assemble(&dir, "a", ".globl _start\n_start: call foo\n");
    assert_links(&dir, "ld", &["a.o", "-w", "-o", "out"]);
}

/// Severity: rejection (GNU mode); same rule as above, for a duplicate symbol.
/// Repro: `ld a.o b.o --no-warnings -o x` with `x` defined in both → GNU ld 2.42 rc 0.
#[test]
fn gnu_no_warnings_writes_the_output_through_a_duplicate_definition() {
    let dir = scratch("no-warnings-dup");
    assemble(&dir, "a", ".globl _start\n_start: ret\n.globl x\nx: ret\n");
    assemble(&dir, "b", ".globl x\nx: ret\n");
    assert_links(&dir, "ld", &["a.o", "b.o", "--no-warnings", "-o", "out"]);
}

/// Severity: rejection (ld.lld mode, under `--fatal-warnings`).
/// Reference: LLD 23 lists `--warn-execstack` among the GNU options it
/// accepts and ignores (no "unknown argument", no effect), so
/// `ld.lld -z execstack --warn-execstack --fatal-warnings` links silently.
/// bald as ld.lld acts on it as GNU ld does: "warning: enabling an
/// executable stack because of -z execstack", which `--fatal-warnings`
/// makes fatal.
/// Repro: `ld.lld n.o -z execstack --warn-execstack --fatal-warnings -o x`
/// (n.o has a non-exec `.note.GNU-stack`) → LLD 23 rc 0; bald rc 1.
/// Offending code: `crates/bald-args-parse-a/src/elf.rs` (`"--warn-execstack"` arm, no `state.common.lld` gate).
#[test]
fn lld_ignores_warn_execstack() {
    let dir = scratch("lld-warn-execstack");
    assemble(&dir, "n", START_STACK);
    assert_links(&dir, "ld.lld", &["n.o", "-z", "execstack", "--warn-execstack", "--fatal-warnings", "-o", "out"]);
}

/// Severity: rejection (ld.lld mode, under `--fatal-warnings`); same root
/// cause as `lld_ignores_warn_execstack`.
/// Reference: LLD 23 also ignores `--warn-shared-textrel`; with `-z notext`
/// it writes the DT_TEXTREL library without a warning. bald as ld.lld turns
/// on GNU's "creating a DT_TEXTREL" warning.
/// Repro: `ld.lld -shared -z notext --warn-shared-textrel --fatal-warnings tr.o -o x`
/// (`movabs $g, %rax` in `.text`) → LLD 23 rc 0; bald rc 1.
/// Offending code: `crates/bald-args-parse-a/src/elf.rs` (`"--warn-textrel" | "--warn-shared-textrel"` arm).
#[test]
fn lld_ignores_warn_shared_textrel() {
    let dir = scratch("lld-warn-shared-textrel");
    assemble(&dir, "tr", ".globl f\n.text\nf: movabs $g, %rax\n ret\n.data\n.globl g\ng: .quad 0\n");
    assert_links(
        &dir,
        "ld.lld",
        &["tr.o", "-shared", "-z", "notext", "--warn-shared-textrel", "--fatal-warnings", "-o", "out"],
    );
}

/// Severity: acceptance (GNU mode, under `--fatal-warnings`) / missing warning.
/// Reference: GNU ld (elflink.c `elf_link_add_object_symbols`) warns
/// "alignment 1 of normal symbol `x' in dd.o is smaller than 8 used by the
/// common definition in c.o" (plus "NOTE: alignment discrepancies can cause
/// real problems") whenever a real definition overrides a COMMON symbol and
/// the definition's section is less aligned than the common. GNU ld 2.42
/// warns without any option, so `--fatal-warnings` fails the link.
/// Repro: `printf '.comm x,8,8\n' | as -o c.o; printf '.globl x\n.data\nx: .quad 1\n' | as -o dd.o;
/// ld s.o c.o dd.o --fatal-warnings -o y` → GNU rc 1; bald rc 0, no warning.
/// Offending code: no such check exists; `crates/bald-elf-common-policy/src/warnings.rs`
/// has only the `--warn-common` messages.
#[test]
fn gnu_warns_when_a_definition_is_less_aligned_than_the_common_it_overrides() {
    let dir = scratch("common-align");
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c", ".comm x,8,8\n");
    assemble(&dir, "dd", ".globl x\n.data\nx: .quad 1\n");
    assert_fails(&dir, "ld", &["s.o", "c.o", "dd.o", "--fatal-warnings", "-o", "out"]);
}

/// Severity: acceptance (GNU mode, under `--fatal-warnings`) / missing warning.
/// Reference: GNU ld warns "size of symbol `x' changed from 16 in c2.o to 8
/// in d8.o" (plus "NOTE: size discrepancies can cause real problems") when a
/// sized definition replaces an earlier COMMON of a different size (also a
/// DSO definition replacing a COMMON). GNU ld 2.42 warns without any
/// option, so `--fatal-warnings` fails.
/// Repro: `printf '.comm x,16,8\n' | as -o c2.o; printf '.globl x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n' | as -o d8.o;
/// ld s.o c2.o d8.o --fatal-warnings -o y` → GNU rc 1; bald rc 0, no warning.
/// Offending code: no such check exists (see `bald-elf-common-policy`).
#[test]
fn gnu_warns_when_a_definition_changes_the_size_of_a_common() {
    let dir = scratch("common-size");
    assemble(&dir, "s", START_STACK);
    assemble(&dir, "c2", ".comm x,16,8\n");
    assemble(&dir, "d8", ".globl x\n.data\n.p2align 3\nx: .quad 1\n.size x,8\n.type x,@object\n");
    assert_fails(&dir, "ld", &["s.o", "c2.o", "d8.o", "--fatal-warnings", "-o", "out"]);
}

/// Severity: rejection (GNU mode), low.
/// Reference: GNU ld decides whether a warning is fatal when it is emitted:
/// a warning printed while the command line is parsed ("-z bogus ignored")
/// before `--fatal-warnings` has been read stays a warning, and the link
/// succeeds. `ld n.o -z bogus --fatal-warnings` → GNU ld 2.42 rc 0 (only
/// `--fatal-warnings -z bogus` fails).
/// Repro: as above → bald rc 1 "1 warning(s) treated as errors".
/// Offending code: `--fatal-warnings` is applied to the whole run's warning
/// count at the end (`bald-args-diagnostics`), regardless of position.
#[test]
fn gnu_parse_time_warning_before_fatal_warnings_is_not_fatal() {
    let dir = scratch("parse-warning-order");
    assemble(&dir, "n", START_STACK);
    assert_links(&dir, "ld", &["n.o", "-z", "bogus", "--fatal-warnings", "-o", "out"]);
}

/// Severity: acceptance (ld.lld mode, under `--fatal-warnings`) / missing warning.
/// Reference: LLD 23 (`readSymbolOrderingFile`) warns "<file>: duplicate
/// ordered symbol: _start" for a name listed twice in
/// `--symbol-ordering-file` (unless `--no-warn-symbol-ordering`); with
/// `--fatal-warnings` the link fails.
/// Repro: `printf '_start\n_start\n' > o.txt; ld.lld n.o --symbol-ordering-file=o.txt --fatal-warnings -o x`
/// → LLD 23 rc 1; bald rc 0, no warning.
/// Offending code: `crates/bald-layout-bin-ordering/src/lib.rs` `symbol_order_sections`
/// (only the missing-symbol warning).
#[test]
fn lld_warns_about_a_duplicate_ordered_symbol() {
    let dir = scratch("dup-ordered");
    assemble(&dir, "n", START_STACK);
    std::fs::write(dir.join("o.txt"), "_start\n_start\n").unwrap();
    assert_fails(&dir, "ld.lld", &["n.o", "--symbol-ordering-file=o.txt", "--fatal-warnings", "-o", "out"]);
}
