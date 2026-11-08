//! Round-34 audit: GNU ld's lexer skips characters that are invalid in its
//! current state with a warning, wherever they appear.

use bald_script_parse::parse_linking_for;

/// Severity: wrong-output (rejects a script GNU ld links).
/// Rule: in GNU ld's SCRIPT lexer state (`SECTIONS` level, output-section
/// headers) any character that starts no token is reported as "ignoring
/// invalid character `X' in script" and skipped (`ldlex.l`: `<*>.
/// lex_warn_invalid`). That includes `*`, `?` and `@` between an output
/// section's name and its `:`, between `:`/`AT(...)` and `{`, and between
/// `SECTIONS` and `{`. bald already skips them in most positions (top-level
/// statements, after `}`), but not in these.
/// Repro: `SECTIONS { .text : { *(.text) } .foo* : { BYTE(1) } }` links with
/// GNU ld 2.42 (output section `.foo`, one warning); bald: "expected a symbol
/// name". Likewise `.foo ? :`, `.foo : @ {`, `.foo : AT(0x10) @ {`, `SECTIONS @ {`.
/// Offender: output-section header parsing in `bald-script-parse-top` /
/// `bald-script-parse-*` (no invalid-character skip at these positions).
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
