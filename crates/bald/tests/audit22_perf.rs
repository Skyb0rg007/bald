//! Round-22 audit: performance rewrites (archive scan prefetch, LLD
//! insertion ranks) and the CTF function-prototype repair (1ad3f94e2).
#![cfg(target_os = "linux")]

use std::process::Command;

/// The "Function objects" binding of `symbol` in one part of an
/// `objdump --ctf` dump, without its type ID (IDs differ between linkers).
fn binding(part: &str, symbol: &str) -> Option<String> {
    part.lines().find(|line| line.trim_start().starts_with(&format!("{symbol} -> "))).map(|line| {
        let rest = line.trim_start();
        match rest.split_once(": ") {
            Some((_, ty)) => ty.to_owned(),
            None => rest.to_owned(),
        }
    })
}

/// The dump part of the CTF archive member for `unit` (empty if none).
fn child<'a>(text: &'a str, unit: &str) -> &'a str {
    text.split("CTF archive member:")
        .skip(1)
        .find(|part| part.lines().next().is_some_and(|line| line.trim_end().ends_with(&format!("/{unit}:"))))
        .unwrap_or("")
}

/// Severity: wrong-output. Input: compiler-generated (two `gcc -gctf -O1
/// -c` files, each with a file-local `static` helper named `lookup` with its
/// own signature; a.c also has an `int (*on_event)(int)` hook, the same
/// signature as b.c's `lookup`; same-named static helpers are routine in C
/// projects; found by re-fuzzing the 1ad3f94e2 prototype vote with static
/// and weak functions added to the round-20 CTF differential fuzzer, seeds
/// 1-60, where about a third of the `-r` links differ in `lookup`-style
/// static function bindings).
///
/// The two `lookup` prototypes tie (one definition each). libctf breaks the
/// tie by the type that appears first in the inputs: GCC's named function
/// type `int (int)` is the same CTF type as a.c's anonymous `on_event`
/// target, which precedes a.c's own `int *(const char *)`. GNU ld 2.44's
/// `-r` output therefore binds the shared parent's `lookup` to `int (*)
/// (int)` and moves a.c's prototype to a.c's child (an unrelated earlier
/// file holding only an `int (*)(int)` pointer has the same effect; with the
/// pointer in a later file a.c's prototype wins). bald's `binding_conflicts`
/// (crates/bald-ctf-dedup/src/bindings.rs) breaks the tie by the first
/// *binding*, so its parent binds `lookup` to a.c's `int *(*) (const char *)`
/// and b.c's child gets `int (*) (int)`: `ctf_lookup_by_symbol_name(parent,
/// "lookup")` answers with a different prototype than GNU's.
#[test]
fn tied_function_prototypes_prefer_the_type_seen_first_in_any_input() {
    for tool in ["gcc", "objdump"] {
        if Command::new(tool).arg("--version").output().map_or(true, |out| !out.status.success()) {
            eprintln!("skipping: {tool} not available");
            return;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let sources = [
        (
            "a",
            "static int *lookup(const char *name) { static int slot; return name ? &slot : 0; }\n\
             void *keep_a = (void *)&lookup;\nint (*on_event)(int);\n",
        ),
        ("b", "static int lookup(int id) { return id; }\nvoid *keep_b = (void *)&lookup;\n"),
    ];
    for (name, text) in sources {
        std::fs::write(d.join(format!("{name}.c")), text).unwrap();
        let out = Command::new("gcc")
            .current_dir(d)
            .args(["-gctf", "-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .output()
            .unwrap();
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported: {}", String::from_utf8_lossy(&out.stderr));
            return;
        }
    }
    let bin = d.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), bin.join("ld")).unwrap();
    let out = Command::new(bin.join("ld"))
        .current_dir(d)
        .env("BALD_CACHE", "0")
        .args(["-r", "a.o", "b.o", "-o", "all.o"])
        .output()
        .unwrap();
    assert!(out.status.success(), "bald ld -r failed: {}", String::from_utf8_lossy(&out.stderr));
    let dump = Command::new("objdump").current_dir(d).args(["--ctf=.ctf", "all.o"]).output().unwrap();
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    if !text.contains("Function objects") {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    }
    let parent = text.split("CTF archive member:").next().unwrap_or("");
    let found =
        (binding(parent, "lookup"), binding(child(&text, "a.c"), "lookup"), binding(child(&text, "b.c"), "lookup"));
    assert_eq!(
        (found.0.as_deref(), found.1.as_deref(), found.2.as_deref()),
        (
            Some("(kind 5) int (*) (int) (aligned at 0x8)"),
            Some("(kind 5) int *(*) (const char *) (aligned at 0x8)"),
            None
        ),
        "GNU ld 2.44 binds the parent's `lookup` to `int (*) (int)` (first seen, as a.c's `on_event` target) \
         and a.c's child to its own prototype; bald:\n{text}"
    );
}
