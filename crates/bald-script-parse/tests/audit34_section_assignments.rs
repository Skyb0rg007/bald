//! Assignments inside an output section description whose names are lexed
//! with the reference linkers' filename/wildcard characters.

use bald_script_parse::parse_linking_for;

fn symbols(text: &str, lld: bool) -> Result<Vec<Vec<u8>>, String> {
    let script = parse_linking_for(text, None, false, lld).map_err(|error| error.to_string())?;
    Ok(script
        .sections
        .map(|sections| sections.symbols().iter().map(|symbol| symbol.0.to_vec()).collect())
        .unwrap_or_default())
}

/// Inside an output section description both reference linkers read
/// `NAME = expr;` as an assignment even when NAME holds filename/wildcard
/// characters (`* ? [ ] : / ~ + ! ^`): GNU ld's lexer is in its wildcard
/// state and returns `a*b` as one NAME; LLD's `readAssignment` sees the
/// token followed by `=`.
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

/// A statement cannot start with `=`: GNU ld rejects it ("syntax error");
/// ld.lld accepts it as filename selectors and defines nothing.
#[test]
fn a_statement_never_assigns_a_symbol_named_equals() {
    for statement in ["= 2;", "= 0x100;", "= symbol;", "= 1/0;", "=;", "= (.text)"] {
        let text = format!("SECTIONS {{ .text : {{ *(.text) {statement} }} }}");
        assert!(symbols(&text, false).is_err(), "GNU ld rejects {statement:?}");
        let names = symbols(&text, true).expect("LLD reads the tokens as filename selectors");
        assert!(!names.iter().any(|symbol| symbol == b"="), "{statement:?}: {names:?}");
    }
    // Quoting the name makes this an actual assignment in both personalities.
    for lld in [false, true] {
        let names = symbols("SECTIONS { .text : { *(.text) \"=\" = 2; } }", lld).unwrap();
        assert!(names.iter().any(|symbol| symbol == b"="), "lld={lld}: {names:?}");
    }
}

/// Inside an output section, the name in `HIDDEN(...)`/`PROVIDE(...)` is
/// lexed like a statement-initial name: GNU ld takes `*`, `?` and `!` as
/// name characters; LLD reads a lone `*`/`?` token as the name.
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

/// GNU ld's wildcard lexer state returns `SORT*`, `REVERSE`, `EXCLUDE_FILE`,
/// `INPUT_SECTION_FLAGS` and `AT` as keywords, so `SORT = 2;` in an output
/// section is a syntax error. LLD reads it as an assignment.
#[test]
fn gnu_wildcard_keywords_are_not_assignment_names() {
    for name in [
        "SORT",
        "SORT_BY_NAME",
        "SORT_BY_ALIGNMENT",
        "SORT_NONE",
        "SORT_BY_INIT_PRIORITY",
        "REVERSE",
        "EXCLUDE_FILE",
        "INPUT_SECTION_FLAGS",
        "AT",
    ] {
        let text = format!("SECTIONS {{ .text : {{ *(.text) {name} = 2; }} }}");
        assert!(symbols(&text, false).is_err(), "GNU ld: {text} is a syntax error");
        let names = symbols(&text, true).unwrap_or_else(|error| panic!("lld: {text}: {error}"));
        assert!(names.iter().any(|symbol| symbol == name.as_bytes()), "lld: {text}: {names:?}");
    }
}

/// LLD's top-level `readLinkerScript` tests the command keywords before
/// `readAssignment`, so `ENTRY = 2;` fails ("( expected, but got =").
/// GNU ld rejects them too (they are SCRIPT-state keywords).
#[test]
fn lld_top_level_command_keywords_are_not_assignment_names() {
    for name in [
        "ENTRY",
        "EXTERN",
        "GROUP",
        "INCLUDE",
        "INPUT",
        "MEMORY",
        "NOCROSSREFS",
        "NOCROSSREFS_TO",
        "OUTPUT",
        "OUTPUT_ARCH",
        "OUTPUT_FORMAT",
        "PHDRS",
        "REGION_ALIAS",
        "SEARCH_DIR",
        "SECTIONS",
        "TARGET",
        "VERSION",
    ] {
        let text = format!("SECTIONS {{ .text : {{ *(.text) }} }} {name} = 2;");
        assert!(symbols(&text, true).is_err(), "ld.lld: {text} is an error");
    }
}
