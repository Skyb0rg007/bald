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

/// Severity: wrong-output (a .def file GNU ld accepts is rejected).
/// Reference: GNU ld's deffilep.y reads `VERSION NUMBER '.' NUMBER`, where a
/// NUMBER is a DIGITS token (`[0-9][0-9a-fA-Fx]*`) converted by
/// `strtoul (s, 0, 0)`: `VERSION 0x10.0x2`, `VERSION 70000.1` and
/// `VERSION 1a.2` all link with `i686-w64-mingw32-ld -shared g.o t.def`
/// (GNU ld 2.42; binutils 2.44 deffilep.y has the same rules).
/// Repro: bald (`-m i386pe`) fails "t.def:1: invalid VERSION `0x10.0x2`".
/// Offender: bald-pe-definition/src/lib.rs image_version(), which reads a
/// GNU component as a decimal u16.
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
