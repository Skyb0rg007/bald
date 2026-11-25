//! GNU version-script commas.

use bald_version_script::VersionScript;

/// GNU ld's version-script lexer returns `,` and `:` as tokens in every
/// version-script state and no rule takes a comma, so any comma (and any
/// colon outside a node body) is a syntax error, not a skipped character.
#[test]
fn gnu_version_script_commas_are_syntax_errors() {
    for text in [
        "V1 { foo; ,bar; };",
        ",V1 { foo; };",
        "V1 , { foo; };",
        "V1 { global:, foo; };",
        "V1 { foo; }; V2 { bar; } V1, V1;",
        "V1 : { foo; };",
        "V1 { foo; } : ;",
    ] {
        assert!(VersionScript::parse(text).is_err(), "{text}");
    }
}
