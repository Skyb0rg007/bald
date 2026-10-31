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
        assert_eq!(sections.output(b".again").unwrap().body.len(), 2);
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
        // GNU parses CLASS inside an output body as an ordinary file selector;
        // its eventual missing-file error belongs to input loading, not parsing.
        if let Ok(parsed) = bald_script_parse::parse_linking_for(&source, None, false, false) {
            assert_eq!(body, ".x : { CLASS(c) }");
            let sections = parsed.sections.unwrap();
            assert!(sections.classes.is_none());
            assert!(!sections.output(b".x").unwrap().class_reference);
        }
    }
}

#[test]
fn deferred_explicit_scripts_share_class_namespace_without_losing_selection() {
    let parse = |text: &[u8], classes| {
        bald_script_parse::parse_linking_bytes_with_context(
            text,
            None,
            false,
            true,
            (None, None),
            0x1000,
            bald_script_parse::Context {
                search_dirs: None,
                memory: None,
                classes,
                defer_classes: true,
                defer_inserts: false,
            },
        )
        .unwrap()
        .sections
        .unwrap()
    };
    let definitions = parse(b"SECTIONS { CLASS(c) { KEEP(*(.text.a)) } }", None);
    assert!(!definitions.classes.as_ref().unwrap()[b"c".as_slice()].used);
    let references = parse(
        b"SECTIONS { .text : { CLASS(c) } .again : { CLASS(c) } }",
        definitions.classes.as_deref(),
    );
    assert!(references.classes.as_ref().unwrap()[b"c".as_slice()].used);
    assert_eq!(references.output(b".again").unwrap().body.len(), 1);
    assert!(
        matches!(references.place("a.o", b".text.a", 6), Some(Place::Into { name, .. }) if name == b".text")
    );
    let duplicate = bald_script_parse::parse_linking_bytes_with_context(
        b"SECTIONS { CLASS(c) { *(.data) } }",
        None,
        false,
        true,
        (None, None),
        0x1000,
        bald_script_parse::Context {
            search_dirs: None,
            memory: None,
            classes: definitions.classes.as_deref(),
            defer_classes: true,
            defer_inserts: false,
        },
    );
    assert!(duplicate.is_err());
}

#[test]
fn common_selection_index_follows_command_replacement_and_class_expansion() {
    for source in [
        "SECTIONS { .common : { *(COMMON) } }",
        "SECTIONS { CLASS(c) { *(COMMON) } .common : { CLASS(c) } }",
    ] {
        let mut sections = bald_script_parse::parse_linking_for(source, None, false, true)
            .unwrap()
            .sections
            .unwrap();
        assert!(
            matches!(sections.common_place(), Some(Place::Into { name, .. }) if name == b".common")
        );
        let original = sections.commands().to_vec();
        sections.edit_commands(Vec::clear);
        assert!(sections.common_place().is_none());
        sections.edit_commands(|commands| *commands = original);
        assert!(
            matches!(sections.common_place(), Some(Place::Into { name, .. }) if name == b".common")
        );
    }
}
