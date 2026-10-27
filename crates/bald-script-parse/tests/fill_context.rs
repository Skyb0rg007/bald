use bald_script_parse::parse_linking_bytes_with_pages;
use bald_script_sections::SecCommand;

fn fill(
    expression: &str,
    lld: bool,
    trailer: bool,
    pages: (Option<u64>, Option<u64>),
) -> Result<Vec<u8>, String> {
    let body = if trailer {
        format!(".probe : {{ BYTE(1) . += 8; }} = {expression}")
    } else {
        format!(".probe : {{ BYTE(1) FILL({expression}) . += 8; }}")
    };
    let text = format!("MEMORY {{ R : ORIGIN = 0x400000, LENGTH = 65536 }} SECTIONS {{ {body} }}");
    let script = parse_linking_bytes_with_pages(text.as_bytes(), None, false, lld, pages, 4096)
        .map_err(|e| e.to_string())?;
    let sections = script.sections.unwrap();
    let output = sections.output(b".probe").unwrap();
    if trailer {
        return Ok(output.fill.as_ref().unwrap().bytes.clone());
    }
    Ok(output
        .body
        .iter()
        .find_map(|command| match command {
            SecCommand::Fill(fill) => Some(fill.bytes.clone()),
            SecCommand::Assign(_) | SecCommand::Input(_) | SecCommand::Data(_) => None,
        })
        .unwrap())
}

#[test]
fn lexical_width_survives_absolute_wrappers() {
    for trailer in [false, true] {
        for (expression, bytes) in [
            ("ABSOLUTE(0x1234)", vec![0x12, 0x34]),
            (
                "(ABSOLUTE((ABSOLUTE(0x0012345678))))",
                vec![0, 0x12, 0x34, 0x56, 0x78],
            ),
        ] {
            assert_eq!(
                fill(expression, false, trailer, (None, None)).unwrap(),
                bytes
            );
        }
        assert_eq!(
            fill("ABSOLUTE(0x1234)", true, trailer, (None, None)).unwrap(),
            [0, 0, 0x12, 0x34]
        );
        assert_eq!(
            fill("ABSOLUTE(0x1234) + 0", false, trailer, (None, None)).unwrap(),
            [0, 0, 0x12, 0x34]
        );
    }
}

#[test]
fn fill_frontend_context_is_distinct_from_layout() {
    for trailer in [false, true] {
        for expression in [
            "SIZEOF(.probe)",
            "SIZEOF(.absent)",
            "ALIGNOF(.probe)",
            "SIZEOF_HEADERS + 7",
            "ALIGN(16)",
        ] {
            assert!(
                fill(expression, false, trailer, (None, None)).is_err(),
                "{expression}"
            );
        }
        for (expression, value) in [
            ("ALIGN(17,16)", 17),
            ("ALIGN(16)", 0),
            ("ADDR(.absent)", 0),
            ("ALIGNOF(.absent)", 1),
        ] {
            assert_eq!(
                fill(expression, true, trailer, (None, None)).unwrap(),
                u32::to_be_bytes(value)
            );
        }
        assert_eq!(
            fill("ORIGIN(R)", false, trailer, (None, None)).unwrap(),
            [0; 4]
        );
        assert_eq!(
            fill("LENGTH(R)", false, trailer, (None, None)).unwrap(),
            [255; 4]
        );
        assert_eq!(
            fill("ORIGIN(R)", true, trailer, (None, None)).unwrap(),
            [0, 0x40, 0, 0]
        );
        assert_eq!(
            fill("LENGTH(R)", true, trailer, (None, None)).unwrap(),
            [0, 1, 0, 0]
        );
        assert!(fill("ORIGIN(unknown)", true, trailer, (None, None)).is_err());
    }
}

#[test]
fn page_constants_use_consumer_phase() {
    for trailer in [false, true] {
        assert_eq!(
            fill("CONSTANT(MAXPAGESIZE)", false, trailer, (None, None)).unwrap(),
            [0; 4]
        );
        assert_eq!(
            fill("CONSTANT(MAXPAGESIZE)", false, trailer, (Some(8192), None)).unwrap(),
            [0, 0, 32, 0]
        );
        assert_eq!(
            fill(
                "CONSTANT(COMMONPAGESIZE)",
                false,
                trailer,
                (None, Some(8192))
            )
            .unwrap(),
            [0, 0, 32, 0]
        );
        assert_eq!(
            fill("CONSTANT(MAXPAGESIZE)", true, trailer, (Some(8192), None)).unwrap(),
            [0; 4]
        );
        assert!(
            fill(
                "CONSTANT(COMMONPAGESIZE)",
                true,
                trailer,
                (None, Some(8192))
            )
            .is_err()
        );
    }
    for pages in [(None, None), (Some(65536), None), (None, Some(8192))] {
        let script = parse_linking_bytes_with_pages(
            b"SECTIONS { .custom (TYPE = 0x70000000 + CONSTANT(MAXPAGESIZE)) : { BYTE(1) } }",
            None,
            false,
            false,
            pages,
            4096,
        )
        .unwrap();
        assert_eq!(
            script.sections.unwrap().output(b".custom").unwrap().sh_type,
            Some(0x70000000 + pages.0.unwrap_or(4096).max(pages.1.unwrap_or(4096)) as u32)
        );
    }
}

#[test]
fn section_type_can_be_resolved_after_target_and_options() {
    let script = parse_linking_bytes_with_pages(b"SECTIONS { .custom (TYPE = 0x70000000 + CONSTANT(MAXPAGESIZE) + CONSTANT(COMMONPAGESIZE)) : { BYTE(1) } }", None, false, false, (None,None), 4096).unwrap();
    let mut sections = script.sections.unwrap();
    bald_script_fill_eval::resolve_types(&mut sections, 65536, 8192).unwrap();
    assert_eq!(
        sections.output(b".custom").unwrap().sh_type,
        Some(0x70012000)
    );
    bald_script_fill_eval::resolve_types(&mut sections, 4096, 4096).unwrap();
    assert_eq!(
        sections.output(b".custom").unwrap().sh_type,
        Some(0x70002000)
    );
}

#[test]
fn conditional_fill_values_keep_phase_specific_validation() {
    for trailer in [false, true] {
        for lld in [false, true] {
            assert_eq!(
                fill("(1 ? 7 : ALIGN(16))", lld, trailer, (None, None)).unwrap(),
                [0, 0, 0, 7]
            );
            assert_eq!(
                fill(
                    "(1 ? 7 : CONSTANT(COMMONPAGESIZE))",
                    lld,
                    trailer,
                    (None, None)
                )
                .unwrap(),
                [0, 0, 0, 7]
            );
        }
        assert!(fill("(0 ? ORIGIN(unknown) : 7)", true, trailer, (None, None)).is_err());
        assert!(fill("ALIGN(1,unknown)", true, trailer, (None, None)).is_err());
        assert!(fill("ALIGN(unknown)", true, trailer, (None, None)).is_err());
        assert_eq!(
            fill("(0 ? ORIGIN(unknown) : 7)", false, trailer, (None, None)).unwrap(),
            [0, 0, 0, 7]
        );
    }
}

#[test]
fn phdr_page_constants_follow_parser_phase_including_guards() {
    for (pages, maximum, common) in [
        ((None, None), 0, 0),
        ((Some(8192), None), 8192, 0),
        ((None, Some(16384)), 0, 16384),
    ] {
        let script = parse_linking_bytes_with_pages(b"PHDRS { maximum CONSTANT(MAXPAGESIZE); common CONSTANT(COMMONPAGESIZE); guarded (CONSTANT(MAXPAGESIZE) ? 1 : 2); } SECTIONS { .text : { BYTE(1) } }",None,false,false,pages,4096).unwrap();
        let sections = script.sections.unwrap();
        assert_eq!(sections.phdrs()[0].p_type, maximum);
        assert_eq!(sections.phdrs()[1].p_type, common);
        assert_eq!(sections.phdrs()[2].p_type, if maximum == 0 { 2 } else { 1 });
    }
}

#[test]
fn type_preview_does_not_reject_valid_final_page_options() {
    let script = parse_linking_bytes_with_pages(
        b"SECTIONS { .custom (TYPE = 0xfffffffe + CONSTANT(MAXPAGESIZE)) : { BYTE(1) } }",
        None,
        false,
        false,
        (None, None),
        4096,
    )
    .unwrap();
    let mut sections = script.sections.unwrap();
    assert!(sections.has_deferred_types());
    bald_script_fill_eval::resolve_types(&mut sections, 1, 1).unwrap();
    assert_eq!(sections.output(b".custom").unwrap().sh_type, Some(u32::MAX));
    assert!(bald_script_fill_eval::resolve_types(&mut sections, 4096, 4096).is_err());
    let script = parse_linking_bytes_with_pages(
        b"SECTIONS { .custom (TYPE = 1 / (CONSTANT(MAXPAGESIZE) - 4096)) : { BYTE(1) } }",
        None,
        false,
        false,
        (None, None),
        4096,
    )
    .unwrap();
    let mut sections = script.sections.unwrap();
    bald_script_fill_eval::resolve_types(&mut sections, 8192, 4096).unwrap();
    assert_eq!(sections.output(b".custom").unwrap().sh_type, Some(0));
}

#[test]
fn lld_type_keeps_its_own_parse_phase() {
    for pages in [(None, None), (Some(8192), None), (None, Some(8192))] {
        let script = parse_linking_bytes_with_pages(
            b"SECTIONS { .custom (TYPE = 0x70000000 + CONSTANT(MAXPAGESIZE)) : { BYTE(1) } }",
            None,
            false,
            true,
            pages,
            4096,
        )
        .unwrap();
        let sections = script.sections.unwrap();
        assert!(!sections.has_deferred_types());
        assert_eq!(
            sections.output(b".custom").unwrap().sh_type,
            Some(0x70000000)
        );
        assert!(parse_linking_bytes_with_pages(b"SECTIONS { .custom (TYPE = 0x70000000 + CONSTANT(COMMONPAGESIZE)) : { BYTE(1) } }",None,false,true,pages,4096).is_err());
    }
}

#[test]
fn lld_trailers_take_one_primary_unless_parenthesized() {
    for expression in ["LENGTH(R) + 1", "ORIGIN(R) >> 12", "1 ? 2 : 3"] {
        assert!(
            fill(expression, true, true, (None, None)).is_err(),
            "{expression}"
        );
        assert!(
            fill(expression, true, false, (None, None)).is_ok(),
            "{expression}"
        );
        assert!(
            fill(&format!("({expression})"), true, true, (None, None)).is_ok(),
            "{expression}"
        );
    }
}

#[test]
fn discard_descriptions_end_trailer_expressions_without_narrowing_hex() {
    for suffix in [
        "/DISCARD/ : { *(.bss) }",
        "/DISCARD/ /* comment */ : { *(.bss) }",
    ] {
        let text = format!(
            "SECTIONS {{ .probe : {{ BYTE(1) . += 8; }} = ABSOLUTE(0x0012345678) {suffix} }}"
        );
        let script =
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, false, (None, None), 4096)
                .unwrap();
        assert_eq!(
            script
                .sections
                .unwrap()
                .output(b".probe")
                .unwrap()
                .fill
                .as_ref()
                .unwrap()
                .bytes,
            [0, 0x12, 0x34, 0x56, 0x78]
        );
    }
}

#[test]
fn section_type_reads_regions_and_canonical_aliases() {
    for lld in [false, true] {
        for (expression, want) in [
            ("ORIGIN(R)", 7),
            ("LENGTH(alias)", 19),
            ("ORIGIN(alias) + LENGTH(R)", 26),
        ] {
            let text = format!(
                "MEMORY {{ R : ORIGIN = 7, LENGTH = 19 }} REGION_ALIAS(\"alias\", R) SECTIONS {{ .probe (TYPE = {expression}) : {{ BYTE(1) }} }}"
            );
            let script = parse_linking_bytes_with_pages(
                text.as_bytes(),
                None,
                false,
                lld,
                (None, None),
                4096,
            )
            .unwrap();
            assert_eq!(
                script.sections.unwrap().output(b".probe").unwrap().sh_type,
                Some(want)
            );
        }
    }
    let script = parse_linking_bytes_with_pages(b"MEMORY { R : ORIGIN = 7, LENGTH = 19 } REGION_ALIAS(\"alias\", R) SECTIONS { .probe (TYPE = ORIGIN(alias) + CONSTANT(MAXPAGESIZE)) : { BYTE(1) } }", None, false, false, (None, None), 4096).unwrap();
    let mut sections = script.sections.unwrap();
    bald_script_fill_eval::resolve_types(&mut sections, 8192, 4096).unwrap();
    assert_eq!(sections.output(b".probe").unwrap().sh_type, Some(8199));
}

#[test]
fn gnu_type_region_dependencies_follow_final_page_options() {
    for query in ["ORIGIN(R)", "LENGTH(alias)", "ORIGIN(outer)"] {
        let text = format!(
            "MEMORY {{ R : ORIGIN = 0x70000000 + CONSTANT(MAXPAGESIZE), LENGTH = 0x70000000 + CONSTANT(COMMONPAGESIZE) outer : ORIGIN = ORIGIN(R), LENGTH = 16 }} REGION_ALIAS(\"alias\", R) SECTIONS {{ .probe (TYPE = {query}) : {{ BYTE(1) }} }}"
        );
        let script =
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, false, (None, None), 4096)
                .unwrap();
        let mut sections = script.sections.unwrap();
        assert!(sections.has_deferred_types());
        bald_script_fill_eval::resolve_types(&mut sections, 8192, 4096).unwrap();
        let want = if query.starts_with("LENGTH") {
            0x70001000
        } else {
            0x70002000
        };
        assert_eq!(sections.output(b".probe").unwrap().sh_type, Some(want));
    }
}

#[test]
fn gnu_type_regions_see_later_redeclarations_and_forward_definitions() {
    for prefix in ["MEMORY { R : ORIGIN = 1, LENGTH = 16 }", ""] {
        let text = format!(
            "{prefix} SECTIONS {{ .before (TYPE = ORIGIN(R)) : {{ BYTE(1) }} }} MEMORY {{ R : ORIGIN = 7, LENGTH = 32 }} SECTIONS {{ .after (TYPE = ORIGIN(R)) : {{ BYTE(1) }} }}"
        );
        let script =
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, false, (None, None), 4096)
                .unwrap();
        let mut sections = script.sections.unwrap();
        bald_script_fill_eval::resolve_types(&mut sections, 4096, 4096).unwrap();
        assert_eq!(sections.output(b".before").unwrap().sh_type, Some(7));
        assert_eq!(sections.output(b".after").unwrap().sh_type, Some(7));
    }
}

#[test]
fn gnu_type_region_failures_are_checked_after_the_final_namespace_is_known() {
    for memory in ["", "MEMORY { R : ORIGIN = ORIGIN(R), LENGTH = 16 }"] {
        let text = format!("{memory} SECTIONS {{ .probe (TYPE = ORIGIN(R)) : {{ BYTE(1) }} }}");
        let script =
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, false, (None, None), 4096)
                .unwrap();
        assert!(
            bald_script_fill_eval::resolve_types(&mut script.sections.unwrap(), 4096, 4096)
                .is_err()
        );
    }
}

#[test]
fn lld_type_and_fill_recursive_regions_fail_without_exhausting_the_stack() {
    for directive in [
        ".probe (TYPE = ORIGIN(R)) : { BYTE(1) }",
        ".probe : { BYTE(1) FILL(ORIGIN(R)) }",
    ] {
        let text = format!(
            "MEMORY {{ R : ORIGIN = LENGTH(R), LENGTH = ORIGIN(R) }} SECTIONS {{ {directive} }}"
        );
        assert!(
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, true, (None, None), 4096)
                .is_err()
        );
    }
}

#[test]
fn thousand_distinct_region_queries_fail_cleanly_on_the_default_test_stack() {
    let mut memory = String::from("MEMORY { R0 : ORIGIN = 1, LENGTH = 16 ");
    for index in 1..1000 {
        memory.push_str(&format!(
            "R{index} : ORIGIN = ORIGIN(R{}), LENGTH = 16 ",
            index - 1
        ));
    }
    memory.push_str("} ");
    for lld in [false, true] {
        let text = format!("{memory} SECTIONS {{ .probe (TYPE = ORIGIN(R999)) : {{ BYTE(1) }} }}");
        let result =
            parse_linking_bytes_with_pages(text.as_bytes(), None, false, lld, (None, None), 4096);
        if lld {
            assert!(result.is_err());
        } else {
            let mut sections = result.unwrap().sections.unwrap();
            assert!(bald_script_fill_eval::resolve_types(&mut sections, 4096, 4096).is_err());
        }
    }
    let fill = format!("{memory} SECTIONS {{ .probe : {{ BYTE(1) FILL(ORIGIN(R999)) }} }}");
    assert!(
        parse_linking_bytes_with_pages(fill.as_bytes(), None, false, true, (None, None), 4096)
            .is_err()
    );
}
