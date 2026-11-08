//! Round-34 audit: GNU version-script commas.

use bald_version_script::VersionScript;

/// Severity: accepts-invalid. Fixed.
/// Rule: GNU ld's version-script lexer returns `,` and `:` as tokens in every
/// version-script state (`ldlex.l`: `<VERS_START,VERS_NODE,VERS_SCRIPT>[:,;]
/// { RTOKEN(*yytext); }`), and no version-script grammar rule takes a comma,
/// so any comma (and any colon outside a node body) is "syntax error in VERSION script" (GNU ld 2.42/2.44). Only
/// characters that start no token at all are skipped with an "ignoring
/// invalid character" warning.
/// Repro: `V1 { foo; ,bar; };`, `V1 , { foo; };`, `V2 { bar; } V1, V1;`, `V1 : { foo; };` all
/// fail with GNU ld; bald warns "ignoring invalid character" and links.
/// Offender: `bald-version-script-lex/src/lib.rs` `tokenize_bytes_for`, whose
/// GNU invalid-character arms (depth 0 and `implicit::WORD[byte] == 0`) also
/// swallowed `,` and a depth-0 `:`.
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
