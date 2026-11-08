//! Round-34 audit: GNU bracket expressions as glibc fnmatch(3) reads them.
//! GNU ld matches script section/file patterns with `fnmatch(pattern, name, 0)`.

use bald_symbol_pattern::Pattern;

/// Severity: wrong-output.
/// Rule: GNU ld matches input-section and file patterns with glibc
/// fnmatch(3), whose bracket expressions accept POSIX collating symbols
/// `[.c.]` and equivalence classes `[=c=]` as members (in the C locale each
/// stands for the single character `c`), including as range endpoints.
/// Repro: `SECTIONS { .bar : { *(.f[[.o.]]o) } }` puts `.foo` into `.bar`
/// with GNU ld 2.42; bald leaves `.foo` an orphan. Likewise `[[=o=]]`.
/// Offender: `bald-symbol-pattern/src/lib.rs` `match_class`, which reads the
/// `[` of `[.`/`[=` as an ordinary member.
#[test]
fn collating_symbols_and_equivalence_classes_are_bracket_members() {
    for (pattern, name) in
        [("[[.a.]]", "a"), ("[[=a=]]", "a"), ("[[.-.]]", "-"), ("[[.a.]-c]", "b"), (".f[[.o.]]o", ".foo")]
    {
        assert!(Pattern::parse(pattern).matches(name.as_bytes()), "{pattern} should match {name} as fnmatch does");
    }
}

/// Severity: wrong-output.
/// Rule: glibc fnmatch(3) reads `[:name:]` inside a bracket as a character
/// class only when `name` is made of lowercase letters; otherwise the `[` is
/// an ordinary member (`[[:Z:]` is the set `[`, `:`, `Z`). A lowercase but
/// unknown class name fails the match only when scanning reaches it, so
/// `[o[:foo:]]` still matches `o`.
/// Repro: `*(.f[o[:foo:]]o)` places `.foo` with GNU ld 2.42, not with bald;
/// `Pattern::parse("[[:Z:]").matches(b"Z")` is false in bald, true in fnmatch.
/// Offender: `bald-symbol-pattern/src/lib.rs` `match_class`, which returns
/// `Malformed` for any unrecognised `[:...:]` name.
#[test]
fn class_names_follow_glibc_bracket_rules() {
    for (pattern, name) in
        [("[[:Z:]", "Z"), ("[[:a!:]", "a"), ("*[-[:?:]", "--"), ("[o[:foo:]]", "o"), (".f[o[:foo:]]o", ".foo")]
    {
        assert!(Pattern::parse(pattern).matches(name.as_bytes()), "{pattern} should match {name} as fnmatch does");
    }
}
