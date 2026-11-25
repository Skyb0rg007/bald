use bald_args_defsym_lex::parse;

/// GNU ld lexes `--defsym` text in its DEFSYMEXP state, whose names are
/// `[_a-zA-Z/.\\$~][_a-zA-Z0-9/.\\$~]*`, so `-` always ends a name; LLD reads
/// the text as an expression, where `-` is an operator. Both reject
/// `--defsym a-b=1` with a syntax error (GNU ld 2.42/2.44: "syntax error";
/// ld.lld 18/23: "= expected, but got -"). A script *statement* `a-b = 1;`
/// is different: there `a-b` is one name for both linkers.
#[test]
fn hyphen_ends_a_gnu_defsym_name() {
    assert!(parse("a-b=1", false, None).is_err(), "`a-b=1` must be a syntax error");
    // `a-=1` stays GNU's compound assignment to `a`.
    let (name, rest, op) = parse("a-=1", false, None).unwrap();
    assert_eq!((name.as_str(), rest, op), ("a", "1", Some("-")));
}

#[test]
fn hyphen_ends_an_lld_defsym_name() {
    assert!(parse("a-b=1", true, None).is_err(), "`a-b=1` must be a syntax error");
}
