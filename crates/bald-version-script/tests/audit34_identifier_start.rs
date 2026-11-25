//! GNU version-script identifiers cannot start with a digit or `::`.

use bald_version_script::{ExportVersion, VersionScript};

/// GNU ld's `V_IDENTIFIER` cannot start with a digit, so the lexer skips
/// leading digits with a warning; `::` cannot start one either (two `:`
/// tokens are a syntax error).
#[test]
fn gnu_identifiers_skip_leading_digits_and_reject_leading_colons() {
    let script = VersionScript::parse("V1 { global: foo; local: 1*; };").unwrap();
    assert!(script.classify(b"bar").is_none(), "`local: 1*;` is `local: *;` for GNU ld");
    let script = VersionScript::parse("V1 { 1foo; };").unwrap();
    assert!(matches!(script.classify_explicit(b"foo", false), Some(ExportVersion::Node(_))), "`1foo` names `foo`");
    assert!(VersionScript::parse("V1 { ::foo; };").is_err(), "`::foo` is a syntax error");
}
