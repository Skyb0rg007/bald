//! Repeated script clauses keep each frontend's occurrence before reduction.
use bald_script_parse::parse_linking_for;
use bald_script_sections::Place;

fn entry(text: &str, lld: bool) -> Option<Vec<u8>> {
    let load = |_: &std::path::Path| Ok(b"ENTRY(included)".to_vec());
    parse_linking_for(text, Some(&load), false, lld)
        .unwrap()
        .entry
        .map(|name| name.as_bytes().to_vec())
}

#[test]
fn repeated_entry_keeps_the_last_gnu_and_first_lld_occurrence() {
    for (text, gnu, lld) in [
        ("ENTRY(one) ENTRY(two)", "two", "one"),
        ("ENTRY(one) INCLUDE inc.ld", "included", "one"),
        ("INCLUDE inc.ld ENTRY(two)", "two", "included"),
        ("ENTRY(one) ENTRY(one)", "one", "one"),
    ] {
        assert_eq!(entry(text, false).unwrap(), gnu.as_bytes(), "GNU {text}");
        assert_eq!(entry(text, true).unwrap(), lld.as_bytes(), "LLD {text}");
    }
    let sections = "ENTRY(one) SECTIONS { ENTRY(two) .text : { *(.text) } }";
    assert_eq!(entry(sections, false).unwrap(), b"two");
    // LLD reads `ENTRY(two)` inside SECTIONS as an output section name.
    assert!(parse_linking_for(sections, None, false, true).is_err());
}

#[test]
fn input_prefixes_follow_frontend_cardinality_and_order() {
    for (prefix, gnu_ok, lld_ok) in [
        ("INPUT_SECTION_FLAGS(SHF_ALLOC)", true, true),
        (
            "INPUT_SECTION_FLAGS(SHF_ALLOC) EXCLUDE_FILE(x.o)",
            true,
            true,
        ),
        (
            "EXCLUDE_FILE(x.o) INPUT_SECTION_FLAGS(SHF_ALLOC)",
            false,
            true,
        ),
        ("EXCLUDE_FILE(x.o) EXCLUDE_FILE(y.o)", false, true),
        (
            "INPUT_SECTION_FLAGS(SHF_ALLOC) INPUT_SECTION_FLAGS(SHF_WRITE)",
            false,
            true,
        ),
    ] {
        let text = format!("SECTIONS {{ .out : {{ {prefix} *(.data) }} .data : {{ *(.data) }} }}");
        for (lld, ok) in [(false, gnu_ok), (true, lld_ok)] {
            assert_eq!(
                parse_linking_for(&text, None, false, lld).is_ok(),
                ok,
                "lld={lld}: {prefix}"
            );
        }
    }
}

#[test]
fn lld_reads_a_second_flag_filter_as_an_unfiltered_file_pattern() {
    let text = "SECTIONS { .out : { INPUT_SECTION_FLAGS(SHF_ALLOC) \
                INPUT_SECTION_FLAGS(SHF_EXECINSTR) *(.data) } .data : { *(.data) } }";
    let sections = parse_linking_for(text, None, false, true)
        .unwrap()
        .sections
        .unwrap();
    // `*(.data)` is a separate, unfiltered description inside `.out`.
    let placed = sections.place("a.o", b".data", 0);
    assert!(
        matches!(placed, Some(Place::Into { name, .. }) if name == b".out"),
        "{placed:?}"
    );
    // The bogus description names a file literally called INPUT_SECTION_FLAGS.
    let bogus = sections.place("INPUT_SECTION_FLAGS", b"SHF_EXECINSTR", 0x2);
    assert!(
        matches!(bogus, Some(Place::Into { name, .. }) if name == b".out"),
        "{bogus:?}"
    );
    // KEEP closes after that bogus description in LLD, so both reject.
    let keep = "SECTIONS { .out : { KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) \
                INPUT_SECTION_FLAGS(SHF_EXECINSTR) *(.data)) } }";
    for lld in [false, true] {
        assert!(parse_linking_for(keep, None, false, lld).is_err());
    }
}
