#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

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

/// Compile each `(name, source)` with `gcc -gctf -O1 -c`; false when unsupported.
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

/// The "Function objects"/"Data objects" binding line for `symbol` in `part`.
fn binding<'a>(part: &'a str, symbol: &str) -> &'a str {
    part.lines().find(|line| line.trim_start().starts_with(&format!("{symbol} -> "))).unwrap_or("")
}

/// Both tags conflict, so every definition moves to its unit's child and the
/// parent keeps only forwards. A child type must keep citing its own unit's
/// concrete definition: GNU ld 2.44 writes b.c's child as `struct s1 { struct
/// s0 e; }` with `e` -> b.c's complete `struct s0` (size 4, member `x`).
#[test]
fn private_struct_member_keeps_its_units_concrete_tag() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "struct s0 { double m0; };\nstruct s1 { int m0; };\nstruct s0 a;\nstruct s1 c;\n"),
            ("b", "struct s0 { int x; };\nstruct s1 { struct s0 e; };\nstruct s1 b;\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let child = child_part(&text, "b.c");
    let member = child.lines().find(|line| line.trim_start().starts_with("[0x0] e: ")).unwrap_or("");
    assert!(
        member.contains("(kind 6) struct s0 (size 0x4)"),
        "GNU ld 2.44 types b.c's `struct s1` member `e` as b.c's complete `struct s0`; bald cites \
         the parent's forward:\n{member}\n\n{text}"
    );
}

/// libctf picks the shared definition of a conflicting ordinary name by how
/// often *types* cite it (pointers, qualifiers, members, arrays, function
/// arguments and returns, plus the definition); data-object and function symbol
/// bindings do not vote. Here a.c's `t` is cited by `t *` and b.c's by nothing,
/// so GNU ld 2.44 keeps `t` (long) and `pa` in the shared parent and moves
/// b.c's `t` (int) with `gv`/`gw` into b.c's child.
#[test]
fn symbol_bindings_do_not_vote_for_the_shared_typedef() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(d, &[("a", "typedef long t;\nt *pa;\n"), ("b", "typedef int t;\nt gv;\nt gw;\n")]) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 10) t (size 0x8)") && binding(parent, "pa").contains("t *"),
        "GNU ld 2.44 keeps the pointer-cited `t` (long) and `pa` in the shared parent and moves \
         b.c's `t` (int, only bound by variables) to b.c's child; bald lets the variable bindings \
         vote:\n{text}"
    );
}

/// GCC names each function's CTF function type after the function, so the two
/// `f` function types are an ordinary-name conflict and libctf keeps the most
/// popular one (b.c and c.c both define `int (*) ()` named `f`) in the shared
/// parent, moving a.c's `unsigned char (*) ()` and its `f` binding to a.c's
/// child; GNU ld 2.44's parent binds `f -> int (*) ()`.
/// `ctf_lookup_by_symbol_name(parent, "f")` returns the minority prototype.
#[test]
fn shared_function_binding_follows_the_most_popular_prototype() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("a", "extern unsigned char f(void);\nvoid *u(void) { return (void *)&f; }\n"),
            ("b", "int f(void) { return 0; }\n"),
            ("c", "extern int f(void);\nvoid *v(void) { return (void *)&f; }\n"),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o", "c.o"], "all.o") else { return };
    let shared = binding(parent_part(&text), "f");
    assert!(
        shared.contains("(kind 5) int (*) ()"),
        "GNU ld 2.44 binds the shared parent's `f` to the prototype two units agree on, `int (*) \
         ()`, and moves a.c's `unsigned char (*) ()` to a.c's child; bald keeps the first \
         input's:\n{shared}\n\n{text}"
    );
}
