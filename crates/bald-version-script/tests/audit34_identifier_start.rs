//! Round-34 audit: GNU version-script identifiers cannot start with a digit
//! or `::`.

use bald_version_script::{ExportVersion, VersionScript};

/// Severity: wrong-output. Fixed.
/// Rule: GNU ld's version-node identifier is
/// `V_IDENTIFIER [*?.$_a-zA-Z\[\]\-\!\^\\]([*?.$_a-zA-Z0-9\[\]\-\!\^\\]|::)*`;
/// a digit cannot start one, so the lexer reports "ignoring invalid character
/// `1'" and skips it, and the identifier starts after the digits. `::` cannot
/// start one either: two `:` tokens are a syntax error.
/// Repro (GNU ld 2.42, `-shared --version-script`):
/// `V1 { global: foo; local: 1*; };` hides every other symbol (the pattern is
/// `*`), bald keeps them global (pattern `1*` matches nothing);
/// `V1 { 1foo; };` exports `foo@@V1`, bald leaves `foo` unversioned;
/// `V1 { ::foo; };` is a syntax error, bald accepts it.
/// Offender: `bald-version-script-lex/src/lib.rs` `tokenize_inner`, which
/// starts a node-body word at a digit or `::`.
#[test]
fn gnu_identifiers_skip_leading_digits_and_reject_leading_colons() {
    let script = VersionScript::parse("V1 { global: foo; local: 1*; };").unwrap();
    assert!(script.classify(b"bar").is_none(), "`local: 1*;` is `local: *;` for GNU ld");
    let script = VersionScript::parse("V1 { 1foo; };").unwrap();
    assert!(matches!(script.classify_explicit(b"foo", false), Some(ExportVersion::Node(_))), "`1foo` names `foo`");
    assert!(VersionScript::parse("V1 { ::foo; };").is_err(), "`::foo` is a syntax error");
}
