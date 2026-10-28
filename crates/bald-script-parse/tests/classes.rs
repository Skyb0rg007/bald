use bald_script_sections::Place;

#[test]
fn classes_select_at_definition_position_and_emit_inputs_at_first_reference() {
    for (first, expected) in [(true, ".class"), (false, ".text")] {
        let class = "CLASS(c) { *(.text.a) *(.rodata) }";
        let text = ".text : { *(.text*) *(.rodata) }";
        let source = format!(
            "SECTIONS {{ {} {} .class : {{ CLASS(c) }} .again : {{ CLASS(c) }} }}",
            if first { class } else { text },
            if first { text } else { class }
        );
        let sections = bald_script_parse::parse_linking_for(&source, None, false, true)
            .unwrap()
            .sections
            .unwrap();
        for name in [b".text.a".as_slice(), b".rodata"] {
            assert!(
                matches!(sections.place("a.o", name, 2), Some(Place::Into { name, .. }) if name == expected.as_bytes())
            );
        }
        assert!(sections.output(b".again").unwrap().class_reference);
        assert!(sections.output(b".again").unwrap().body.is_empty());
    }
}

#[test]
fn invalid_classes_diagnose_without_becoming_output_section_names() {
    for body in [
        "CLASS(c) {}",
        "CLASS(c) {} CLASS(c) {}",
        ".x : { CLASS(c) }",
        "CLASS(c) {} CLASS(d) { CLASS(c) } .x : { CLASS(d) }",
    ] {
        let source = format!("SECTIONS {{ {body} }}");
        assert!(bald_script_parse::parse_linking_for(&source, None, false, true).is_err());
        assert!(bald_script_parse::parse_linking_for(&source, None, false, false).is_err());
    }
}
