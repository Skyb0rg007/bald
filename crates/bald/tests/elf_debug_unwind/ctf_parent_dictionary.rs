#![cfg(target_os = "linux")]
//! Round-12 audit of the native Rust CTF linker (GNU personality), compared
//! with GNU ld 2.44 (libctf) and read back with `objdump --ctf` (libctf).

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

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files whose `struct s` differs, each with the usual `typedef struct s
/// s_t;`, a `const struct s`, an array of `struct s`, and a struct that embeds
/// `struct s` by value at the same layout; found with a 500-file synthetic
/// project whose `cfg_t` typedef names a struct that varies per file, and with
/// randomly generated multi-file type graphs).
/// libctf hashes a tagged struct or union that is *cited* by another type by
/// its name only, and stops propagating a tag conflict at that citation: every
/// citer (typedef, const/volatile, array, and the members of an otherwise
/// identical struct; round 10/11 fixed only pointers and function types)
/// stays in the shared parent dictionary, citing a parent forward `struct s`,
/// while the differing `struct s` definitions go to the children. GNU ld 2.44
/// therefore keeps `s_t`, `const struct s`, `struct s [4]`, an identical
/// embedding `struct box` and the `g1`/`g2`/`c1`/`c2`/`a1`/`a2` bindings shared. bald's
/// `citation` (crates/bald-ctf-link/src/lib.rs) only rewrites pointer and
/// function referents, so all of these move into per-unit children with the
/// unit's complete struct: `ctf_lookup_by_name(parent, "s_t")` and
/// `ctf_lookup_by_symbol_name(parent, "g1")` succeed with GNU and fail with
/// bald.
#[test]
fn non_pointer_citers_of_conflicted_struct_stay_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let unit = |n: u32, member: &str| {
        format!(
            "struct s {{ {member}; }};\ntypedef struct s s_t;\ns_t g{n};\nconst struct s c{n};\n\
             struct s a{n}[4];\n"
        )
    };
    let one = unit(1, "int v");
    let two = unit(2, "long v");
    if !compile(d, &[("u1", &one), ("u2", &two)]) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["u1.o", "u2.o"], "both.o") else { return };
    let parent = parent_part(&text);
    for needle in ["(kind 10) s_t", "g1 -> ", "g2 -> ", "c1 -> ", "a2 -> ", "(kind 9) struct s"] {
        assert!(
            parent.contains(needle),
            "GNU ld 2.44 keeps `s_t`, `const struct s`, `struct s [4]` and their bindings in the \
             shared parent (citing a parent forward `struct s`); bald moves them to the children \
             (missing `{needle}` in the parent):\n{text}"
        );
    }

    // By-value embedding: the outer struct's layout is identical in both units
    // (the inner structs differ only in a member name), so libctf shares it.
    let embed = |n: u32, member: &str| {
        format!(
            "struct in {{ int {member}; }};\nstruct box {{ long id; struct in body; }};\n\
             struct box *b{n};\n"
        )
    };
    let three = embed(3, "x");
    let four = embed(4, "y");
    if !compile(d, &[("u3", &three), ("u4", &four)]) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["u3.o", "u4.o"], "embed.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 6) struct box") && parent.contains("(kind 9) struct in"),
        "GNU ld 2.44 keeps the identical `struct box` in the shared parent with its `body` \
         member citing a parent forward `struct in`; bald moves it to the children:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (a definition `int
/// sum(node_t *n)` / `node_t head;` in one file and the header-style
/// declarations `extern int sum(struct node *); extern struct node head;` in
/// another: the typedef and tag spellings of the same type, which is how most
/// C projects declare things in headers versus define them).
/// When two units bind the same symbol name to different types, GNU ld 2.44
/// (libctf) keeps the first input's binding in the shared parent dictionary
/// and moves only the later, differing bindings into their units' children.
/// bald moves every binding of such a name into the children, so the shared
/// parent has no `sum` or `head` entry at all:
/// `ctf_lookup_by_symbol_name(parent, "sum")` (and `objdump --ctf`'s parent
/// "Function objects"/"Data objects") find the definition's type with GNU and
/// nothing with bald.
#[test]
fn differing_symbol_bindings_keep_first_in_parent() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            (
                "a",
                "struct node { int v; struct node *next; };\ntypedef struct node node_t;\nnode_t head;\n\
                 int sum(node_t *n) { int s = 0; for (; n; n = n->next) s += n->v; return s; }\n",
            ),
            (
                "b",
                "struct node { int v; struct node *next; };\nextern struct node head;\n\
                 extern int sum(struct node *);\nint main(void) { return sum(&head); }\n",
            ),
        ],
    ) {
        return;
    }
    let Some(text) = bald_relocatable(d, &["a.o", "b.o"], "both.o") else { return };
    let parent = parent_part(&text);
    assert!(
        parent.contains("sum -> ") && parent.contains("head -> "),
        "GNU ld 2.44 keeps the first input's `sum`/`head` bindings (node_t spelling) in the shared \
         parent and only b.c's differing ones in its child; bald drops both from the parent:\n{text}"
    );
}
