#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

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

/// libctf only treats *tagged* types (struct/union/enum tags) as wholly
/// ambiguous. For an ordinary name such as a typedef, GNU ld 2.44 keeps the
/// most common definition (the first on a tie) in the shared parent dictionary
/// and moves only the minority definitions into their translation units'
/// children.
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

/// GNU ld writes the first partial link as a shared parent holding `T` (int)
/// and a child for b.c shadowing it with `T` (long), and links that object
/// again, keeping all three definitions (the common `T` (short) shared, the
/// other two in children).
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

/// libctf's nominal (by-name) citation through pointers applies to struct and
/// union tags only. GNU ld 2.44 keeps `enum e *`, the function types using it
/// and the `f1`/`f2` bindings in each unit's child, next to that unit's
/// complete `enum e`. A libctf consumer resolving `f1`'s argument in the shared
/// dictionary gets an incomplete enum ("Type is not a complete type", no
/// enumerators) where GNU's output gives the unit's complete enum.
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

/// When the link has a single CTF input, GNU ld 2.44 (libctf) keeps that
/// input's compilation-unit name in the output dictionary header (`ctf_cuname`,
/// shown by `objdump --ctf` as "Compilation unit name"), for `-r` and for final
/// executables alike.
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
