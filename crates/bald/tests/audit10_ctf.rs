#![cfg(target_os = "linux")]
//! Round-10 audit of the native Rust CTF linker (GNU personality), compared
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

/// Severity: rejection. Input: compiler-generated (two `gcc -gctf -c` files
/// with differing `struct s` definitions, each referenced through a pointer
/// global, partially linked by GNU ld 2.44 `-r`, as a prebuilt relocatable
/// or archive member would be).
/// GNU ld (libctf) writes such a partial link as a shared parent holding a
/// forward `struct s` and the `struct s *` pointer type that cites it, plus
/// one child dictionary per translation unit holding that unit's concrete
/// `struct s` (a child may shadow a parent name). GNU ld links that object
/// again (`-r` or final) without complaint. bald's native merger copies the
/// parent's forward into each output child next to the concrete definition,
/// then rejects its own result: "invalid merged CTF graph: CTF dictionary 2
/// has duplicate root-visible name [115] in namespace 6". Any link that
/// consumes a GNU-produced relocatable with a conflicted, pointer-cited
/// struct fails.
#[test]
fn gnu_partial_link_with_parent_forward_links_again() {
    if !Path::new(GNU_LD).exists() {
        eprintln!("skipping: {GNU_LD} not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("m1", "struct s { int v; };\nstruct s *p1;\nint f1(void) { return p1->v; }\n"),
            ("m2", "struct s { long v; };\nstruct s *p2;\nlong f2(void) { return p2->v; }\n"),
        ],
    ) {
        return;
    }
    let out = run(Command::new(GNU_LD).args(["-r", "m1.o", "m2.o", "-o", "gnu.o"]).current_dir(d));
    assert!(out.status.success(), "GNU ld -r failed:\n{}", show(&out));
    let Some(gnu) = ctf_dump(d, "gnu.o") else {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    };
    if !parent_part(&gnu).contains("(kind 9) struct s") {
        eprintln!("skipping: GNU ld did not write a parent forward:\n{gnu}");
        return;
    }
    let ld = gnu_ld(d);
    let out = run(Command::new(&ld).args(["-r", "gnu.o", "-o", "again.o"]).current_dir(d));
    assert!(
        out.status.success(),
        "GNU ld 2.44 relinks its own -r output holding a parent forward `struct s` and per-unit \
         concrete `struct s` children; bald refuses it:\n{}",
        show(&out)
    );
    let text = ctf_dump(d, "again.o").unwrap_or_default();
    assert!(
        text.contains("struct s (size 0x4)") && text.contains("struct s (size 0x8)"),
        "both translation units' `struct s` must survive the relink:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files: each defines its own self-referential `struct node`, and both
/// define the identical `struct list_head { struct node *first; }`, as with
/// a shared list header and file-local node types).
/// GNU ld's default `--ctf-share-types=share-unconflicted` puts "all types
/// that do not have ambiguous definitions into the shared dictionary, where
/// debuggers can easily access them". libctf cites structs through pointers
/// by name, so the conflict in `struct node` stays in the per-unit children
/// and `struct list_head` (identical everywhere) lands once in the shared
/// parent, its pointer member citing a parent forward. bald marks every type
/// that can reach a conflicted name as conflicted itself, through pointers
/// too, so `struct list_head` (and the `l1`/`l2` data-object bindings) are
/// missing from the shared parent and duplicated into every child. A libctf
/// consumer looking `struct list_head` or `l1` up in the shared dictionary
/// (`ctf_lookup_by_name`, `ctf_lookup_by_symbol_name` on `.ctf`) finds it in
/// GNU's output and not in bald's; in a large program one conflicting name
/// empties the shared dictionary of every type that points at it.
#[test]
fn pointer_to_conflicted_struct_keeps_citing_type_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            (
                "l1",
                "struct node { int v; struct node *next; };\n\
                 struct list_head { struct node *first; };\n\
                 struct list_head l1;\nstruct node n1;\n",
            ),
            (
                "l2",
                "struct node { long v; struct node *next; };\n\
                 struct list_head { struct node *first; };\n\
                 struct list_head l2;\nstruct node n2;\n",
            ),
        ],
    ) {
        return;
    }
    let ld = gnu_ld(d);
    let out = run(Command::new(&ld).args(["-r", "l1.o", "l2.o", "-o", "both.o"]).current_dir(d));
    assert!(out.status.success(), "bald -r failed:\n{}", show(&out));
    let Some(text) = ctf_dump(d, "both.o") else {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 6) struct list_head (size"),
        "GNU ld 2.44 keeps the unambiguous `struct list_head` in the shared parent dictionary \
         (its `struct node *` member cites a parent forward); bald's shared parent lacks it:\n{text}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -c`
/// files with differently named enums that share an enumerator name, e.g.
/// `enum color { RED, GREEN }` and `enum light { RED = 7, AMBER }`; common
/// for short names such as `NONE`, `OK` or `RED` across a project).
/// A CTF dictionary holds one enumerator per name, so one of the two enums
/// must move to a child dictionary. GNU ld (libctf) keeps the first enum in
/// the shared parent and moves only the clashing later one into its
/// translation unit's child. bald treats an enumerator clash as a conflict
/// of both enum types and moves both (and every type that reaches them) out
/// of the shared dictionary, although neither enum tag is ambiguous. libctf
/// consumers looking up `enum color` (or the enumerator `RED`) in the
/// shared dictionary find it in GNU's output but not in bald's.
#[test]
fn enumerator_clash_keeps_one_enum_shared() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        &[
            ("e1", "enum color { RED, GREEN };\nenum color e1;\n"),
            ("e2", "enum light { RED = 7, AMBER };\nenum light e2;\n"),
        ],
    ) {
        return;
    }
    let ld = gnu_ld(d);
    let out = run(Command::new(&ld).args(["-r", "e1.o", "e2.o", "-o", "both.o"]).current_dir(d));
    assert!(out.status.success(), "bald -r failed:\n{}", show(&out));
    let Some(text) = ctf_dump(d, "both.o") else {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    };
    let parent = parent_part(&text);
    assert!(
        parent.contains("(kind 8) enum color (size") || parent.contains("(kind 8) enum light (size"),
        "GNU ld 2.44 keeps `enum color` in the shared parent and moves only `enum light` to its \
         child; bald's shared parent holds neither enum:\n{text}"
    );
}

/// Severity: rejection. Input: compiler-generated (`gcc -gctf -c` object).
/// GNU ld 2.44 accepts `--ctf-variables` (keep the CTF variable section in
/// the output) and `--ctf-share-types=<method>` (whose default value is
/// `share-unconflicted`, what the native merger already implements), both
/// listed in its `--help`, and bald's `--help` lists them too. Now that bald
/// links CTF natively (and documents that it already retains variable
/// metadata), it still refuses `--ctf-variables` ("is not implemented"), and
/// rejects the `=` spelling `--ctf-share-types=share-unconflicted` as an
/// unknown flag. A build passing either flag to the linker fails with bald
/// and succeeds with GNU ld.
#[test]
fn ctf_link_options_are_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(d, &[("v", "struct v { int a; };\nstruct v gv;\nstatic int sv;\nint *use = &sv;\n")]) {
        return;
    }
    let ld = gnu_ld(d);
    for flag in ["--ctf-variables", "--ctf-share-types=share-unconflicted"] {
        let out = run(Command::new(&ld).args(["-r", flag, "v.o", "-o", "out.o"]).current_dir(d));
        assert!(out.status.success(), "GNU ld 2.44 accepts `{flag}`; bald refuses it:\n{}", show(&out));
    }
}
