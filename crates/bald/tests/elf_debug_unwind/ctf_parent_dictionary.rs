#![cfg(target_os = "linux")]

use crate::support::{bald_relocatable, compile, parent_part};

/// GNU ld 2.44 therefore keeps `s_t`, `const struct s`, `struct s [4]`, an identical
/// embedding `struct box` and the `g1`/`g2`/`c1`/`c2`/`a1`/`a2` bindings shared.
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
    if !compile(d, "-O1", &[("u1", &one), ("u2", &two)]) {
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
    if !compile(d, "-O1", &[("u3", &three), ("u4", &four)]) {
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

/// When two units bind the same symbol name to different types, GNU ld 2.44
/// (libctf) keeps the first input's binding in the shared parent dictionary and
/// moves only the later, differing bindings into their units' children.
#[test]
fn differing_symbol_bindings_keep_first_in_parent() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    if !compile(
        d,
        "-O1",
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
