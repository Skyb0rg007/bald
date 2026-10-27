use bald_script_parse::parse_linking_bytes_for;
use bald_script_sections::Command;

#[test]
fn phdr_names_keep_bytes_and_frontend_declaration_spelling() {
    for name in [b"text".as_slice(), b"t\xff", b"t\xc3", "t�".as_bytes()] {
        for lld in [false, true] {
            let mut text = b"PHDRS { \"".to_vec();
            text.extend_from_slice(name);
            text.extend_from_slice(b"\" PT_LOAD; } SECTIONS { .text : { BYTE(1) } :\"");
            text.extend_from_slice(name);
            text.extend_from_slice(b"\" }");
            if lld {
                assert!(parse_linking_bytes_for(&text, None, false, lld).is_err());
                let end = text
                    .windows(8)
                    .position(|part| part == b"SECTIONS")
                    .unwrap();
                text.truncate(end);
                text.extend_from_slice(b"SECTIONS { .text : { BYTE(1) } }");
            }
            let script = parse_linking_bytes_for(&text, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            let mut quoted = vec![b'"'];
            quoted.extend_from_slice(name);
            quoted.push(b'"');
            assert_eq!(
                sections.phdrs()[0].name.as_bytes(),
                if lld { &quoted } else { name }
            );
            if !lld {
                let Command::Output(output) = &sections.commands()[0] else {
                    panic!()
                };
                assert_eq!(output.phdrs[0].as_bytes(), name);
            }
        }
    }
}

#[test]
fn raw_phdr_name_is_distinct_from_replacement_character_decoy() {
    let script = parse_linking_bytes_for(
        b"PHDRS { \"t\xff\" PT_LOAD; \"t\xef\xbf\xbd\" PT_NULL; } SECTIONS { .text : { BYTE(1) } :\"t\xff\" }",
        None, false, false,
    ).unwrap();
    let sections = script.sections.unwrap();
    assert_ne!(sections.phdrs()[0].name, sections.phdrs()[1].name);
    let Command::Output(output) = &sections.commands()[0] else {
        panic!()
    };
    assert_eq!(output.phdrs[0], sections.phdrs()[0].name);
}

#[test]
fn phdr_options_collect_value_and_definition_inputs() {
    let script = bald_script_parse::parse(
        "PHDRS { text PT_LOAD FLAGS(4 | DEFINED(entry)) AT(physical); } SECTIONS { .text : { BYTE(1) } :text }",
    ).unwrap();
    let sections = script.sections.unwrap();
    assert_eq!(sections.symbol_refs(), [b"physical".as_slice(), b"entry"]);
    assert_eq!(sections.value_refs(), [b"physical".as_slice()]);
}

#[test]
fn positional_phdrs_keep_the_declared_table_on_the_address_pass() {
    let insertion =
        bald_script_parse::parse("SECTIONS { .added : { BYTE(1) } } INSERT AFTER .text;")
            .unwrap()
            .sections
            .unwrap()
            .inserts;
    let mut ordinary = bald_script_parse::parse("SECTIONS { .added : { BYTE(1) } }")
        .unwrap()
        .sections
        .unwrap();
    ordinary.default_precedes = true;
    ordinary.inserts = insertion.clone();
    assert!(!ordinary.owns_addresses());
    let mut phdrs = bald_script_parse::parse(
        "PHDRS { text PT_LOAD FLAGS(5); } SECTIONS { .text : { BYTE(1) } :text }",
    )
    .unwrap()
    .sections
    .unwrap();
    phdrs.default_precedes = true;
    phdrs.inserts = insertion;
    assert!(phdrs.owns_addresses());
}
