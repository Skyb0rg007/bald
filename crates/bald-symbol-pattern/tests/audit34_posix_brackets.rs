//! GNU ld matches script section/file patterns with glibc
//! `fnmatch(pattern, name, 0)`.

use bald_symbol_pattern::Pattern;

/// fnmatch(3) brackets accept collating symbols `[.c.]` and equivalence
/// classes `[=c=]` (in the C locale, the character `c`), also as range ends.
#[test]
fn collating_symbols_and_equivalence_classes_are_bracket_members() {
    for (pattern, name) in
        [("[[.a.]]", "a"), ("[[=a=]]", "a"), ("[[.-.]]", "-"), ("[[.a.]-c]", "b"), (".f[[.o.]]o", ".foo")]
    {
        assert!(Pattern::parse(pattern).matches(name.as_bytes()), "{pattern} should match {name} as fnmatch does");
    }
}

/// fnmatch(3) reads `[:name:]` as a class only when `name` is lowercase
/// letters; otherwise `[` is an ordinary member. An unknown lowercase class
/// fails only when scanning reaches it, so `[o[:foo:]]` still matches `o`.
#[test]
fn class_names_follow_glibc_bracket_rules() {
    for (pattern, name) in
        [("[[:Z:]", "Z"), ("[[:a!:]", "a"), ("*[-[:?:]", "--"), ("[o[:foo:]]", "o"), (".f[o[:foo:]]o", ".foo")]
    {
        assert!(Pattern::parse(pattern).matches(name.as_bytes()), "{pattern} should match {name} as fnmatch does");
    }
}
