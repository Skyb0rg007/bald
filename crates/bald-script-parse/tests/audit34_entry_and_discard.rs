use bald_script_parse::parse_linking_for;

#[test]
fn gnu_entry_uses_name_tokens_in_both_statement_contexts() {
    for name in ["1234", "0x1234", "123foo", "0xfoo", "-1234"] {
        for script in [format!("ENTRY({name})"), format!("SECTIONS {{ ENTRY({name}) }}")] {
            assert!(parse_linking_for(&script, None, false, false).is_err(), "{script}");
        }
    }
    for (name, expected) in [("_start", "_start"), ("\"1234\"", "1234")] {
        for script in [format!("ENTRY({name})"), format!("SECTIONS {{ ENTRY({name}) }}")] {
            let parsed = parse_linking_for(&script, None, false, false).unwrap();
            assert_eq!(parsed.entry.unwrap().as_bytes(), expected.as_bytes(), "{script}");
        }
    }
}

#[test]
fn discarded_descriptions_retain_program_header_history() {
    for header in ["", "0x1234 (NOLOAD)"] {
        let script = format!(
            "PHDRS {{ text PT_LOAD; data PT_LOAD; }} SECTIONS {{ /DISCARD/ {header} : {{ *(.debug*) }} :text :data .text : {{ *(.text) }} }}"
        );
        let sections = parse_linking_for(&script, None, false, false).unwrap().sections.unwrap();
        let phdrs: Vec<_> = sections.commands()[0].phdrs().iter().map(|name| name.as_bytes()).collect();
        assert_eq!(phdrs, [b"text".as_slice(), b"data".as_slice()]);
    }
}
