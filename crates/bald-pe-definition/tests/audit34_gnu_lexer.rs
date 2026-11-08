//! Audit 34 (ARGS): GNU ld's deffilep.y lexer, as `ld -m i386pe x.def` reads it.
use bald_pe_definition::parse_module_definition;

fn gnu_names(text: &str) -> Vec<String> {
    let definition = parse_module_definition("t.def", text.as_bytes(), true).unwrap();
    definition.exports.iter().map(|export| String::from_utf8_lossy(&export.name).into_owned()).collect()
}

/// Severity: wrong-output (exports silently dropped).
/// Reference: GNU ld's deffilep.y `def_lex` starts a comment at `;` only
/// when it is the first non-blank byte of a line (`saw_newline`); elsewhere
/// the `;` is an unknown byte it skips. `i686-w64-mingw32-ld -shared g.o
/// t.def` with `EXPORTS\n cfun ; dvar\n` exports both `cfun` and `dvar`, and
/// with `EXPORTS ; c\n cfun\n` fails "cannot export c" (GNU ld 2.42).
/// Repro: bald (`-m i386pe`) exports only `cfun`, the rest of the line
/// treated as a comment.
/// Offender: bald-pe-definition/src/lib.rs lex_line(), the `b';'` arm.
#[test]
fn a34_args_10_gnu_semicolon_after_a_token_is_not_a_comment() {
    assert_eq!(gnu_names("EXPORTS\n cfun ; dvar\n"), ["cfun", "dvar"]);
    assert_eq!(gnu_names("EXPORTS\n cfun ;dvar DATA\n"), ["cfun", "dvar"]);
    assert_eq!(gnu_names("EXPORTS ; c\n cfun\n"), ["c", "cfun"]);
    // A leading `;` (after blanks) is still a whole-line comment.
    assert_eq!(gnu_names("; header\nEXPORTS\n   ; note\n cfun\n"), ["cfun"]);
}

/// Severity: wrong-output (wrong export names; the link fails or exports
/// a mangled name GNU never sees).
/// Reference: GNU ld's `def_lex` builds an identifier only from
/// alphanumerics and `$:-_?/@<>` (plus `.` handling); any other byte, such
/// as `#`, `+`, `(`, `)` or `\`, is skipped and ends the identifier.
/// `EXPORTS\n cfun#dvar\n` therefore exports `cfun` and `dvar`
/// (`i686-w64-mingw32-ld -shared g.o t.def`, GNU ld 2.42).
/// Repro: bald (`-m i386pe`) reads one export `cfun#dvar` and fails "targets
/// symbol `_cfun#dvar`, which is undefined".
/// Offender: bald-pe-definition/src/lib.rs `WORD_END` / lex_line() GNU table.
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
