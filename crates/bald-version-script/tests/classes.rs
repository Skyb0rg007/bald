use bald_version_script::{DynamicList, VersionScript};

#[test]
fn unquoted_gnu_posix_classes_have_unpaired_grammar_colons() {
    for expression in [
        "foo[[:digit:]]",
        "foo[![:digit:]]",
        "foo[[:alpha:][:digit:]]",
        "foo[:]",
    ] {
        assert!(
            VersionScript::parse(&format!("V {{ global: {expression}; local: *; }};")).is_err()
        );
        assert!(DynamicList::parse_file(&format!("{{ {expression}; }};")).is_err());
        // Quoting makes the name literal, including all its punctuation.
        let script =
            VersionScript::parse(&format!("V {{ global: \"{expression}\"; local: *; }};")).unwrap();
        assert!(script.classify(expression.as_bytes()).is_some());
    }
}

#[test]
fn long_unmatched_brackets_in_version_patterns() {
    let text = format!("V {{ global: {}; local: *; }};", "[".repeat(262_144));
    assert!(VersionScript::parse(&text).is_ok());
}
