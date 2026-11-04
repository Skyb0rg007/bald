#![cfg(target_os = "linux")]
//! Round-11 audit of the native Rust CTF linker (GNU personality), compared
//! with GNU ld 2.44 (libctf) and read back with `objdump --ctf` (libctf).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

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
            .args(["-gctf", "-O2", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(dir));
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported:\n{}", show(&out));
            return false;
        }
    }
    true
}

/// `objdump --ctf` of `file`, or None when objdump cannot read CTF.
fn ctf_dump(dir: &Path, file: &str) -> Option<String> {
    let out = run(Command::new("objdump").args(["--ctf=.ctf", file]).current_dir(dir));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.contains("Types:").then_some(text)
}

/// The shared parent dictionary's part of an `objdump --ctf` dump.
fn parent_part(dump: &str) -> &str {
    dump.split("CTF archive member:").next().unwrap_or("")
}

/// `bald -r inputs... -o out` (GNU personality); returns the CTF dump.
fn bald_relocatable(dir: &Path, inputs: &[&str], out: &str) -> Option<String> {
    let ld = gnu_ld(dir);
    let result = run(Command::new(&ld).arg("-r").args(inputs).args(["-o", out]).current_dir(dir));
    assert!(result.status.success(), "bald -r failed:\n{}", show(&result));
    let text = ctf_dump(dir, out);
    if text.is_none() {
        eprintln!("skipping: objdump cannot read CTF");
    }
    text
}

/// Severity: wrong-output. Input: compiler-generated (three `gcc -gctf -c`
/// files that each declare a file-local `typedef struct { ... } state_t;`,
/// two of them identical; the same pattern as per-file `state_t`/`priv_t`/
/// `ctx_t` typedefs in most C projects; a 200-file synthetic project and the
/// aarch64 cross toolchain show the same divergence).
/// libctf only treats *tagged* types (struct/union/enum tags) as wholly
/// ambiguous. For an ordinary name such as a typedef, GNU ld 2.44 keeps the
/// most common definition (the first on a tie) in the shared parent
/// dictionary and moves only the minority definitions into their
/// translation units' children. bald moves every definition of a conflicting
/// typedef name, and every type and data-object binding that reaches it, out
/// of the shared dictionary. `ctf_lookup_by_name(parent, "state_t")` and
/// symbol lookups of `st2`/`st3` in the shared dictionary succeed with GNU
/// and fail with bald.
#[test]
fn conflicting_typedef_keeps_most_common_definition_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "typedef struct { int fd; } state_t;\nstate_t st1;\n"),
            ("b", "typedef struct { long pos; char *buf; } state_t;\nstate_t st2;\n"),
            ("c", "typedef struct { long pos; char *buf; } state_t;\nstate_t st3;\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o", "c.o"], "all.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 10) state_t (size 0x10)") && parent.contains("st2 ->"),
        "GNU ld 2.44 keeps the most common `state_t` (and the `st2`/`st3` bindings) in the shared \
         parent and moves only a.c's `state_t` to its child; bald's shared parent lacks it:\n{text}"
    );
}

/// Severity: rejection. Input: compiler-generated (`gcc -gctf -c` files that
/// define different typedefs named `T`; two of them partially linked by GNU
/// ld 2.44 `-r`, as a prebuilt relocatable or a kernel-style `ld -r` step
/// would be, then linked with two more files that agree on a third `T`).
/// GNU ld writes the first partial link as a shared parent holding `T`
/// (int) and a child for b.c shadowing it with `T` (long), and links that
/// object again, keeping all three definitions (the common `T` (short)
/// shared, the other two in children). bald copies the former parent's
/// private `T` (int) into b.c's output child next to b.c's own `T` (long),
/// then rejects its own result: "invalid merged CTF graph: CTF dictionary 2
/// has duplicate root-visible name [84] in namespace 0". (The same happens
/// relinking any GNU `-r` output whose parent typedef is shadowed in a child
/// while a third definition exists; with bald's current sharing policy even
/// `ld -r gnu.o` alone fails.)
#[test]
fn gnu_partial_link_with_shadowed_typedef_links_again() {
    if !Path::new(GNU_LD).exists() {
        eprintln!("skipping: {GNU_LD} not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "typedef int T;\nT t1;\n"),
            ("b", "typedef long T;\nT t2;\n"),
            ("c", "typedef short T;\nT t3;\n"),
            ("e", "typedef short T;\nT t4;\n"),
        ],
    ) {
        return;
    }
    let out = run(Command::new(GNU_LD).args(["-r", "a.o", "b.o", "-o", "gnu.o"]).current_dir(d));
    assert!(out.status.success(), "GNU ld -r failed:\n{}", show(&out));
    let Some(gnu) = ctf_dump(d, "gnu.o") else {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    };
    if !parent_part(&gnu).contains("(kind 10) T (size 0x4)") {
        eprintln!("skipping: GNU ld did not keep `T` in its parent:\n{gnu}");
        return;
    }
    let out = run(Command::new(GNU_LD).args(["-r", "gnu.o", "c.o", "e.o", "-o", "gnu2.o"]).current_dir(d));
    assert!(out.status.success(), "GNU ld relinks its own -r output:\n{}", show(&out));
    let ld = gnu_ld(d);
    let out = run(Command::new(&ld).args(["-r", "gnu.o", "c.o", "e.o", "-o", "again.o"]).current_dir(d));
    assert!(
        out.status.success(),
        "GNU ld 2.44 relinks its -r output (parent `T` shadowed by a child `T`) with more units; \
         bald refuses it:\n{}",
        show(&out)
    );
    let text = ctf_dump(d, "again.o").unwrap_or_default();
    for size in ["0x2", "0x4", "0x8"] {
        assert!(text.contains(&format!("(kind 10) T (size {size})")), "every `T` must survive:\n{text}");
    }
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files with differing `struct s` definitions and functions that take or
/// return `struct s` by value, e.g. `struct s mk1(int)`, `int get1(struct s)`;
/// small structs passed/returned by value are common in C APIs).
/// libctf cites a struct by name from every referring type except a member
/// of another struct or union (round 10 fixed only pointers): GNU ld 2.44
/// keeps the function types `struct s (int)`, `int (struct s)` (their
/// `struct s` a parent forward) and the `mk1`/`get1`/`mk2`/`get2` function-info
/// bindings in the shared parent dictionary. bald treats a by-value function
/// argument or return as a layout dependency, so every such function type
/// and function symbol moves out of the shared dictionary into per-unit
/// children. `ctf_lookup_by_symbol_name(parent, "mk1")` finds the function
/// type with GNU and fails with bald.
#[test]
fn function_types_citing_conflicted_struct_stay_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            (
                "m1",
                "struct s { int v; };\nstruct s mk1(int v) { struct s r = { v }; return r; }\n\
                 int get1(struct s x) { return x.v; }\n",
            ),
            (
                "m2",
                "struct s { long v; };\nstruct s mk2(long v) { struct s r = { v }; return r; }\n\
                 long get2(struct s x) { return x.v; }\n",
            ),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["m1.o", "m2.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("mk1 -> ") && parent.contains("get2 -> ") && parent.contains("(kind 9) struct s"),
        "GNU ld 2.44 keeps `struct s (int)`/`int (struct s)` and the mk1/get1/mk2/get2 function \
         bindings in the shared parent (citing a parent forward `struct s`); bald moves them to \
         the children:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files with differing `enum e` definitions, each with a function taking
/// `enum e *`, e.g. an out-parameter).
/// libctf's nominal (by-name) citation through pointers applies to struct
/// and union tags only. GNU ld 2.44 keeps `enum e *`, the function types
/// using it and the `f1`/`f2` bindings in each unit's child, next to that
/// unit's complete `enum e`. bald's round-10 pointer-forward repair also
/// rewrites pointers to conflicted enums: it puts a forward `enum e`, `enum
/// e *` and both function bindings into the shared parent. A libctf consumer
/// resolving `f1`'s argument in the shared dictionary gets an incomplete
/// enum ("Type is not a complete type", no enumerators) where GNU's output
/// gives the unit's complete enum.
#[test]
fn pointer_to_conflicted_enum_stays_in_children() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("q1", "enum e { A1, B1 };\nint f1(enum e *p) { return *p; }\nenum e g1;\n"),
            ("q2", "enum e { A2 = 5, B2 };\nint f2(enum e *p) { return *p; }\nenum e g2;\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["q1.o", "q2.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        !parent.contains("enum e *") && !parent.contains("(kind 9) enum e"),
        "GNU ld 2.44 keeps `enum e *` (and f1/f2) with each unit's complete `enum e`; bald puts a \
         forward `enum e` and pointers to it in the shared parent:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (one `gcc -gctf -c`
/// file linked alone: a single-file program, or a per-directory `ld -r`).
/// When the link has a single CTF input, GNU ld 2.44 (libctf) keeps that
/// input's compilation-unit name in the output dictionary header
/// (`ctf_cuname`, shown by `objdump --ctf` as "Compilation unit name"), for
/// `-r` and for final executables alike. bald writes the merged dictionary
/// without a CU name, so the attribution is lost: when the partial link is
/// linked again with conflicting units, GNU names that unit's child after
/// the source file, bald (and GNU reading bald's output) after the object
/// path or `unnamed-CU`.
#[test]
fn single_input_link_keeps_compilation_unit_name() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(d, &[("one", "struct s { int a; } g;\nint get(void) { return g.a; }\n")]) {
        return;
    }
    let Some(input) = ctf_dump(d, "one.o") else {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    };
    if !input.contains("Compilation unit name:") {
        eprintln!("skipping: gcc wrote no CU name:\n{input}");
        return;
    }
    let Some(text) = bald_relocatable(d, &["one.o"], "out.o") else { return };
    assert!(
        text.lines().any(|line| line.contains("Compilation unit name:") && line.trim_end().ends_with("one.c")),
        "GNU ld 2.44 keeps the single input's compilation-unit name (one.c) in the output \
         dictionary; bald drops it:\n{text}"
    );
}
