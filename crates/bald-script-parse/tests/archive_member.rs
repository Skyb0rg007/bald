use bald_input_origin::{Origin, Source};
use bald_script_parse::parse;

/// Whether `body`, as the first output section's only content, claims
/// `.text.f` of `file`.
fn claims(body: &str, file: Source<'_>) -> bool {
    let script = format!("SECTIONS {{ .x : {{ {body} }} .y : {{ *(.text.*) }} }}");
    let sections = parse(&script).unwrap_or_else(|e| panic!("{body}: {e}"));
    match sections.sections.unwrap().place(file, b".text.f", 0) {
        Some(bald_script_sections::Place::Into { name, .. }) => name == b".x",
        _ => false,
    }
}

/// GNU ld's `archive:member` file syntax, matched as ld matches it.
#[test]
fn archive_member_patterns() {
    let member = Origin::default()
        .with_archive_name_len(6)
        .source("libm.a(mm.o)");
    let elsewhere = Origin::default()
        .with_archive_name_len(10)
        .source("lib/libm.a(mm.o)");
    let plain = Source::from("mm.o");
    for (body, file, expected) in [
        ("libm.a:mm.o(.text.*)", member, true),
        ("libm.a:mm.o(.text.*)", elsewhere, false),
        ("libm.a:mm.o(.text.*)", plain, false),
        ("libm.a:nn.o(.text.*)", member, false),
        ("*libm.a:(.text.*)", elsewhere, true),
        ("*libm.a:(.text.*)", plain, false),
        ("*:mm.o(.text.*)", elsewhere, true),
        (":mm.o(.text.*)", plain, true),
        (":mm.o(.text.*)", member, false),
        ("EXCLUDE_FILE(*libm.a:*) *(.text.*)", elsewhere, false),
        ("EXCLUDE_FILE(*libm.a:*) *(.text.*)", plain, true),
        ("*(EXCLUDE_FILE(*libm.a:) .text.*)", member, false),
        ("EXCLUDE_FILE(:mm.o) *(.text.*)", member, true),
        ("EXCLUDE_FILE(:mm.o) *(.text.*)", plain, false),
    ] {
        assert_eq!(
            claims(body, file),
            expected,
            "{body} on {:?}",
            file.encoded_parts()
        );
    }
}

/// A file named with the `archive:member` syntax is matched, not loaded.
#[test]
fn archive_member_patterns_are_not_named_files() {
    let script = parse("SECTIONS { .x : { libm.a:mm.o(.text) :nn.o(.text) oo.o(.text) } }")
        .unwrap()
        .sections
        .unwrap();
    assert_eq!(script.named_files(), ["oo.o"]);
}
