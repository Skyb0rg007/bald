//! GNU ld's lexer skips characters that are invalid in its current state
//! with a warning, wherever they appear.

use bald_script_parse::parse_linking_for;

/// In GNU ld's SCRIPT lexer state any character that starts no token is
/// warned about and skipped (`ldlex.l`: `<*>. lex_warn_invalid`), including
/// in output-section headers and between `SECTIONS` and `{`.
#[test]
fn gnu_skips_invalid_characters_in_output_section_headers() {
    for text in [
        "SECTIONS { .text : { *(.text) } .foo* : { BYTE(1) } }",
        "SECTIONS { .text : { *(.text) } .foo ? : { BYTE(1) } }",
        "SECTIONS { .text : { *(.text) } .foo : @ { BYTE(1) } }",
        "SECTIONS { .text : { *(.text) } .foo : AT(0x10) @ { BYTE(1) } }",
        "SECTIONS @ { .text : { *(.text) } }",
    ] {
        if let Err(error) = parse_linking_for(text, None, false, false) {
            panic!("{text}: {error}");
        }
    }
}
