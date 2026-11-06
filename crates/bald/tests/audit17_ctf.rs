#![cfg(target_os = "linux")]
//! Round-17 audit of the native Rust CTF linker (GNU personality) after the
//! nominal-sharing repairs, compared with GNU ld 2.44 (libctf) and read back
//! with `objdump --ctf` (libctf).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

/// bald run as GNU ld (an `ld` symlink in `dir`).
fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Compile each `(name, source)` with `gcc -gctf -c`; false when unsupported.
fn compile(dir: &Path, sources: &[(&str, &str)]) -> bool {
    if !have("gcc", "--version") || !have("objdump", "--version") {
        eprintln!("skipping: gcc/objdump not available");
        return false;
    }
    for (name, source) in sources {
        std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
        let out = run(Command::new("gcc")
            .args(["-gctf", "-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(dir));
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported:\n{}", show(&out));
            return false;
        }
    }
    true
}

/// `bald -r inputs... -o out` (GNU personality); returns the `objdump --ctf`
/// dump, or None when objdump cannot read CTF.
fn bald_relocatable(dir: &Path, inputs: &[&str], out: &str) -> Option<String> {
    let ld = gnu_ld(dir);
    let result = run(Command::new(&ld).arg("-r").args(inputs).args(["-o", out]).current_dir(dir));
    assert!(result.status.success(), "bald -r failed:\n{}", show(&result));
    let dump = run(Command::new("objdump").args(["--ctf=.ctf", out]).current_dir(dir));
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    if !text.contains("Types:") {
        eprintln!("skipping: objdump cannot read CTF");
        return None;
    }
    Some(text)
}

/// The shared parent dictionary's part of an `objdump --ctf` dump.
fn parent_part(dump: &str) -> &str {
    dump.split("CTF archive member:").next().unwrap_or("")
}

/// The part of an `objdump --ctf` dump for the child of `unit` (e.g. `b.c`).
fn child_part<'a>(dump: &'a str, unit: &str) -> &'a str {
    dump.split("CTF archive member:")
        .skip(1)
        .find(|part| part.lines().next().is_some_and(|line| line.trim_end().ends_with(&format!("/{unit}:"))))
        .unwrap_or("")
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files with file-local typedefs of the same name, `typedef long handle_t;`
/// used once and `typedef int handle_t;` used by two members of a `struct
/// pair`; found by a randomized multi-file CTF differential fuzzer, where
/// typedef names such as `state_t`/`key_t` differ per file).
/// When an ordinary (non-tag) name has several definitions, libctf keeps the
/// most *popular* one in the shared parent, counting each citation of the
/// type (pointer, qualifier, member, function argument/return) as well as the
/// definition itself; only a tie falls back to the first input. GNU ld 2.44
/// keeps `handle_t` (int, cited twice) and `struct pair` in the parent and
/// moves `handle_t` (long, cited once) to a.c's child. bald's
/// `private_classes` (crates/bald-ctf-link/src/lib.rs) counts only source
/// records (one per unit), so the tie goes to a.c: the shared parent holds
/// `handle_t` (long), and `struct pair` plus the `p` binding move into b.c's
/// child. `ctf_lookup_by_name(parent, "struct pair")` succeeds with GNU and
/// fails with bald, and the parent's `handle_t` is a different type.
#[test]
fn typedef_conflict_keeps_most_cited_definition_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "typedef long handle_t;\nhandle_t *cur;\n"),
            ("b", "typedef int handle_t;\nstruct pair { handle_t in, out; };\nstruct pair p;\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 6) struct pair")
            && parent.contains("(kind 10) handle_t (size 0x4)")
            && parent.contains("p -> "),
        "GNU ld 2.44 keeps the more often cited `handle_t` (int), `struct pair` and `p` in the \
         shared parent and moves `handle_t` (long) to a.c's child; bald keeps the long one:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files: a.c has `enum color { RED, GREEN }` cited once, b.c has `enum
/// light { RED = 7, AMBER }` cited by a pointer and a function parameter;
/// enumerator names such as `RED`, `NONE` or `OK` often recur across a
/// project's files; found by the randomized CTF differential fuzzer).
/// A CTF dictionary holds one enumerator per name, so one of two enums that
/// share an enumerator must move to a child. libctf resolves this the way it
/// resolves any ordinary-namespace ambiguity: the more often cited enum stays
/// in the shared parent (the first input only on a tie). GNU ld 2.44 keeps
/// `enum light` (and the `l1`/`set_light` bindings) shared and moves `enum
/// color` into a.c's child. bald's enumerator-clash pass in
/// `private_classes` (crates/bald-ctf-link/src/lib.rs) always keeps the first
/// input's enum, so `enum color` is shared and `enum light` moves to b.c's
/// child: `ctf_lookup_by_name(parent, "enum light")` and the parent's
/// enumerator `RED` (7 with GNU, 0 with bald) differ.
#[test]
fn enumerator_clash_keeps_most_cited_enum_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "enum color { RED, GREEN };\nenum color *c1;\n"),
            (
                "b",
                "enum light { RED = 7, AMBER };\nenum light *l1;\n\
                 int set_light(enum light v) { return v; }\n",
            ),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 8) enum light") && !parent.contains("(kind 8) enum color"),
        "GNU ld 2.44 keeps the more often cited `enum light` in the shared parent and moves \
         `enum color` (clashing enumerator RED) to a.c's child; bald keeps the first enum:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files that each define a file-local `struct s` and a file-local typedef
/// `t`: a.c `typedef long t;`, b.c `typedef struct s t; t *p1;`; found by the
/// randomized CTF differential fuzzer on x86-64, i386, s390x and with
/// `-flto`, in `-r`, executable and `-shared` links).
/// b.c's `t` loses the ordinary-name conflict and moves to b.c's child,
/// where it and the `t *` pointer must keep citing b.c's concrete `struct
/// s`. GNU ld 2.44 writes b.c's child as `struct s { long a; }`, `t ->
/// struct s` and `p1 -> t * -> t -> struct s` (complete). bald's nominal
/// rewrite (`nominal_forwards`, crates/bald-ctf-link/src/lib.rs, after
/// 832bf6e53) redirects the pointer through a synthetic copy of `t` that
/// cites the parent's forward `struct s`, and emits that copy as a second,
/// non-root `t` in b.c's child: `p1` resolves to an incomplete `struct s`
/// (no members, size unknown) for every libctf consumer, although b.c's
/// complete definition sits in the same dictionary.
#[test]
fn losing_typedef_citer_keeps_its_units_concrete_struct() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "struct s { double b; };\ntypedef long t;\nt *p2;\nstruct s v;\n"),
            ("b", "struct s { long a; };\ntypedef struct s t;\nt *p1;\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let child = child_part(&text, "b.c");
    let binding = child.lines().find(|line| line.trim_start().starts_with("p1 -> ")).unwrap_or("");
    assert!(
        binding.ends_with("(kind 6) struct s (size 0x8) (aligned at 0x8)"),
        "GNU ld 2.44 binds b.c's `p1` to `t *` -> `t` -> b.c's complete `struct s`; bald binds it \
         through a hidden copy of `t` to the parent's forward `struct s`:\n{binding}\n\n{text}"
    );
}

/// Severity: rejection. Input: compiler-generated (two `gcc -m32 -gctf -c`
/// files whose `struct s` differs, partially linked by GNU ld 2.44 `ld -m
/// elf_i386 -r`, as a prebuilt i386 relocatable or a kernel-style `ld -r`
/// step would be; found by the randomized CTF fuzzer's mixed GNU/bald
/// pipeline under `-m32`).
/// For a link with conflicting types libctf writes a CTF archive (`.ctf`
/// starting with the archive magic), and GNU ld 2.44 records the archive's
/// data model as LP64 (2) even for an ELFCLASS32 i386 output. libctf and GNU
/// ld read such an archive back without complaint (`ld -m elf_i386 -r gp.o
/// c.o` and final links succeed). bald's CTF reader
/// (crates/bald-elf-ctf/src/lib.rs) insists that an archive's model match
/// the ELF class and rejects the object: "gp.o: CTF data model disagrees
/// with ELF class". Every i386 link that consumes a GNU-produced `-r` object
/// with conflicting CTF types fails.
#[test]
fn gnu_i386_partial_link_ctf_archive_links_again() {
    let gnu = std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"));
    if !gnu.exists() || !have("gcc", "--version") {
        eprintln!("skipping: GNU ld 2.44 or gcc not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for (name, source) in [("a", "struct s { long a; } x;\n"), ("b", "struct s { int b; } y;\n"), ("c", "int z;\n")] {
        std::fs::write(d.join(format!("{name}.c")), source).unwrap();
        let out = run(Command::new("gcc")
            .args(["-m32", "-gctf", "-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(d));
        if !out.status.success() {
            eprintln!("skipping: gcc -m32 -gctf unsupported:\n{}", show(&out));
            return;
        }
    }
    let partial = run(Command::new(&gnu).args(["-m", "elf_i386", "-r", "a.o", "b.o", "-o", "gp.o"]).current_dir(d));
    assert!(partial.status.success(), "GNU ld -r failed:\n{}", show(&partial));
    let again = run(Command::new(&gnu).args(["-m", "elf_i386", "-r", "gp.o", "c.o", "-o", "gnu.o"]).current_dir(d));
    assert!(again.status.success(), "GNU ld relinks its own output:\n{}", show(&again));
    let ld = gnu_ld(d);
    let result = run(Command::new(&ld).args(["-m", "elf_i386", "-r", "gp.o", "c.o", "-o", "bald.o"]).current_dir(d));
    assert!(
        result.status.success(),
        "GNU ld 2.44 relinks an i386 `-r` object whose CTF archive header says LP64; bald \
         rejects it:\n{}",
        show(&result)
    );
}
