//! GNU ld's deffilep.y lexer, as `ld -m i386pe x.def` reads it.
use bald_pe_definition::parse_module_definition;

fn gnu_names(text: &str) -> Vec<String> {
    let definition = parse_module_definition("t.def", text.as_bytes(), true).unwrap();
    definition.exports.iter().map(|export| String::from_utf8_lossy(&export.name).into_owned()).collect()
}

/// GNU ld's `def_lex` starts a comment at `;` only when it is the first
/// non-blank byte of a line; elsewhere the `;` is an unknown byte it skips.
#[test]
fn a34_args_10_gnu_semicolon_after_a_token_is_not_a_comment() {
    assert_eq!(gnu_names("EXPORTS\n cfun ; dvar\n"), ["cfun", "dvar"]);
    assert_eq!(gnu_names("EXPORTS\n cfun ;dvar DATA\n"), ["cfun", "dvar"]);
    assert_eq!(gnu_names("EXPORTS ; c\n cfun\n"), ["c", "cfun"]);
    // A leading `;` (after blanks) is still a whole-line comment.
    assert_eq!(gnu_names("; header\nEXPORTS\n   ; note\n cfun\n"), ["cfun"]);
}

/// GNU ld's `def_lex` builds an identifier only from alphanumerics and
/// `$:-_?/@<>` (plus `.` handling); any other byte is skipped and ends it.
#[test]
fn a34_args_11_gnu_identifiers_end_at_bytes_def_lex_skips() {
    for (text, expected) in [
        ("EXPORTS\n cfun#dvar\n", &["cfun", "dvar"][..]),
        ("EXPORTS\n cfun+dvar\n", &["cfun", "dvar"]),
        ("EXPORTS\n cfun(dvar)\n", &["cfun", "dvar"]),
        ("EXPORTS\n cfun # c\n", &["cfun", "c"]),
    ] {
        assert_eq!(gnu_names(text), expected, "{text:?}");
    }
}

/// GNU ld reads `VERSION NUMBER '.' NUMBER`, a NUMBER being a DIGITS token
/// (`[0-9][0-9a-fA-Fx]*`) converted by `strtoul (s, 0, 0)`.
#[test]
fn a34_args_12_gnu_version_numbers_are_strtoul_digits() {
    for (text, expected) in [("VERSION 0x10.0x2\n", (16, 2)), ("VERSION 010.011\n", (8, 9)), ("VERSION 1a.2\n", (1, 2))]
    {
        let definition = parse_module_definition("t.def", text.as_bytes(), true)
            .unwrap_or_else(|error| panic!("{text:?}: {error:#}"));
        assert_eq!(definition.image_version, Some(expected), "{text:?}");
    }
    assert!(parse_module_definition("t.def", b"VERSION 70000.1\n", true).is_ok());
    assert!(parse_module_definition("t.def", b"VERSION a.1\n", true).is_err());
}
