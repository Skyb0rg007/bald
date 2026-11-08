//! Round-34 audit: assignments inside an output section description whose
//! names are lexed with the reference linkers' filename/wildcard characters.

use bald_script_parse::parse_linking_for;

fn symbols(text: &str, lld: bool) -> Result<Vec<Vec<u8>>, String> {
    let script = parse_linking_for(text, None, false, lld).map_err(|error| error.to_string())?;
    Ok(script
        .sections
        .map(|sections| sections.symbols().iter().map(|symbol| symbol.0.to_vec()).collect())
        .unwrap_or_default())
}

/// Severity: wrong-output.
/// Rule: inside an output section description both reference linkers read
/// `NAME = expr;` as a symbol assignment when the first token is followed by
/// a separate `=`, even when that token contains characters that are only
/// valid in a filename/wildcard token there (`* ? [ ] : / ~ + ! ^`). GNU ld's
/// lexer is in its wildcard state at the start of such a statement and
/// returns `a*b` as one NAME, which the `assignment` rule accepts; LLD's
/// `readAssignment` sees the token followed by `=`. GNU ld 2.42 and ld.lld 23
/// both define `a*b = 2`, `a/b`, `*`, `a+b`, ... as symbols.
/// Repro: `SECTIONS { .text : { *(.text) a*b = 2; } }` -> GNU/LLD define
/// `a*b`; bald reads `a*b` as an input-file pattern, then defines a symbol
/// literally named `=` (see the next test). With `a/b = 2;` (and `a~b`, `/ab`,
/// `a+b`, `a!b`, `a^b`) GNU-mode bald instead fails with "cannot open a/b".
/// Offender: output-section statement classification in
/// `bald-script-parse-selectors` (`assignment_name` / `assignment_boundaries`
/// only consider names `optional_statement_name` accepts).
#[test]
fn filename_character_names_followed_by_equals_are_assignments() {
    for lld in [false, true] {
        for name in ["a*b", "a?b", "a:b", "a[b]", "*", "a/b", "a~b", "/ab", "a+b", "a!b", "a^b"] {
            let text = format!("SECTIONS {{ .text : {{ *(.text) {name} = 2; }} }}");
            let names = symbols(&text, lld).unwrap_or_else(|error| panic!("lld={lld}: {text}: {error}"));
            assert!(names.iter().any(|symbol| symbol == name.as_bytes()), "lld={lld}: {text}: {names:?}");
        }
    }
}

/// Severity: wrong-output (accepts-invalid in GNU mode).
/// Rule: a statement cannot start with `=`. GNU ld 2.42 rejects
/// `SECTIONS { .text : { *(.text) = 2; } }` with "syntax error"; ld.lld 23
/// accepts it but defines nothing. Neither ever defines a symbol named `=`.
/// Repro: the script above links with bald in both personalities and the
/// output's symbol table has `0000000000000002 T =` (GNU mode) / `A =` (LLD).
/// Offender: the output-section body statement parser
/// (`bald-script-parse-*`), which accepts `=` as an assignment name.
#[test]
fn a_statement_never_assigns_a_symbol_named_equals() {
    let text = "SECTIONS { .text : { *(.text) = 2; } }";
    assert!(symbols(text, false).is_err(), "GNU ld rejects `= 2;` with a syntax error");
    let names = symbols(text, true).unwrap_or_default();
    assert!(!names.iter().any(|symbol| symbol == b"="), "{names:?}");
}

/// Severity: wrong-output (rejects a valid script).
/// Rule: inside an output section description, the name in
/// `HIDDEN(name = expr)` / `PROVIDE(...)` / `PROVIDE_HIDDEN(...)` is lexed
/// like a statement-initial name: GNU ld's wildcard-state NAME takes `*`, `?`
/// and `!` as name characters, so `HIDDEN(a*b = 2);`, `HIDDEN(a!b = 2);`
/// and `HIDDEN(* = 2);` define `a*b`, `a!b` and `*` (GNU ld 2.42); LLD reads
/// a lone `*`/`?` token as the name, so `HIDDEN(* = 2);` defines `*` (ld.lld 23).
/// Repro: `SECTIONS { .text : { *(.text) HIDDEN(a*b = 2); } }` -> bald:
/// "HIDDEN requires `=`"; `HIDDEN(* = 2)` -> "expected a GNU script name".
/// Offender: the PROVIDE/HIDDEN wrapper name parse used in output-section
/// bodies (`bald-script-parse-*`), which lexes the name in expression state.
#[test]
fn wrapper_names_inside_output_sections_take_wildcard_characters() {
    for (lld, names) in [(false, &["a*b", "a?b", "a!b", "*", "?"][..]), (true, &["*", "?"][..])] {
        for name in names {
            for wrapper in ["HIDDEN", "PROVIDE_HIDDEN"] {
                let text = format!("SECTIONS {{ .text : {{ *(.text) {wrapper}({name} = 2); }} }}");
                let names = symbols(&text, lld).unwrap_or_else(|error| panic!("lld={lld}: {text}: {error}"));
                assert!(names.iter().any(|symbol| symbol == name.as_bytes()), "lld={lld}: {text}: {names:?}");
            }
        }
    }
}
