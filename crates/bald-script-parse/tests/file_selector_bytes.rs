use bald_input_origin::Origin;
use bald_script_parse::parse_linking_bytes_for;
use bald_script_sections::Place;

#[test]
fn raw_file_selectors_and_exclusions_do_not_match_utf8_decoys() {
    for lld in [false, true] {
        for (selector, expected) in [
            (b"\"raw-\xff.o\"(.text)".as_slice(), true),
            (b"\"raw-?.o\"(.text)", true),
            (b"*(EXCLUDE_FILE(\"raw-\xff.o\") .text)", false),
            (b"EXCLUDE_FILE(\"raw-\xff.o\") *(.text)", false),
        ] {
            let mut script = b"SECTIONS { .chosen : { ".to_vec();
            script.extend_from_slice(selector);
            script.extend_from_slice(b" } .other : { *(.text) } }");
            let sections = parse_linking_bytes_for(&script, None, false, lld)
                .unwrap()
                .sections
                .unwrap();
            let display = String::from("raw-�.o");
            let _registration =
                bald_input_origin::native::register(&display, b"raw-\xff.o".to_vec(), 0);
            let raw = Origin::default().with_native(true).source(&display);
            let chosen = |file| matches!(sections.place(file, b".text", 0), Some(Place::Into { name, .. }) if name == b".chosen");
            let outer_lld = lld && selector.starts_with(b"EXCLUDE_FILE");
            let quoted_glob_lld = lld && selector.contains(&b'?');
            let raw_expected = if outer_lld {
                true
            } else if quoted_glob_lld {
                false
            } else {
                expected
            };
            assert_eq!(chosen(raw), raw_expected);
            // This pattern has a wildcard, so the actual replacement character
            // legitimately matches '?' only according to the byte glob grammar.
            if !selector.contains(&b'?') {
                assert_eq!(chosen("raw-�.o".into()), outer_lld || !expected);
            }
        }
    }
}

#[test]
fn raw_archive_member_file_selectors_preserve_both_halves() {
    let display = String::from("lib�.a(member�.o)");
    let _registration =
        bald_input_origin::native::register(&display, b"lib\xff.a(member\xc3.o)".to_vec(), 6);
    let source = Origin::default()
        .with_archive_name_len(8)
        .with_native(true)
        .source(&display);
    for selector in [
        b"\"lib\xff.a:member\xc3.o\"".as_slice(),
        b"\"lib*.a:member?.o\"",
    ] {
        let mut script = b"SECTIONS { .chosen : { ".to_vec();
        script.extend_from_slice(selector);
        script.extend_from_slice(b"(.text) } }");
        let sections = parse_linking_bytes_for(&script, None, false, false)
            .unwrap()
            .sections
            .unwrap();
        assert!(
            matches!(sections.place(source, b".text", 0), Some(Place::Into { name, .. }) if name == b".chosen")
        );
    }
}

#[test]
fn filename_wrappers_are_gnu_only_and_raw_names_remain_named_inputs() {
    for wrapper in [
        "SORT",
        "SORT_BY_NAME",
        "SORT_NONE",
        "REVERSE",
        "SORT_BY_ALIGNMENT",
        "SORT_BY_INIT_PRIORITY",
    ] {
        for name in [b"a.o".as_slice(), b"raw-\xff.o"] {
            let mut script = format!("SECTIONS {{ .chosen : {{ {wrapper}(\"").into_bytes();
            script.extend_from_slice(name);
            script.extend_from_slice(b"\")(.text) } }");
            assert!(parse_linking_bytes_for(&script, None, false, true).is_err());
            if matches!(wrapper, "SORT" | "SORT_BY_NAME" | "SORT_NONE" | "REVERSE") {
                let sections = parse_linking_bytes_for(&script, None, false, false)
                    .unwrap()
                    .sections
                    .unwrap();
                assert_eq!(sections.named_files_bytes(), [name]);
            }
        }
    }
    assert!(
        parse_linking_bytes_for(
            b"SECTIONS { .x : { *(SORT_BY_NAME(.text.*)) } }",
            None,
            false,
            true
        )
        .is_ok()
    );
}

#[test]
fn lld_quoted_file_globs_are_literal_and_outer_exclusions_are_consumed() {
    for lld in [false, true] {
        for (body, expected) in [
            ("\"*.o\"(.text)", !lld),
            ("*(EXCLUDE_FILE(\"*.o\") .text)", lld),
            ("EXCLUDE_FILE(a.o) *(.text)", lld),
            ("EXCLUDE_FILE(a.o) EXCLUDE_FILE(b.o) *(.text)", lld),
            ("EXCLUDE_FILE(a.o) a.o(.text)", lld),
        ] {
            let script = format!("SECTIONS {{ .chosen : {{ {body} }} .other : {{ *(.text) }} }}");
            let parsed = parse_linking_bytes_for(script.as_bytes(), None, false, lld);
            // GNU's grammar takes one EXCLUDE_FILE before the file name.
            if !lld && body.matches("EXCLUDE_FILE").count() > 1 {
                assert!(parsed.is_err(), "{body}");
                continue;
            }
            let sections = parsed.unwrap().sections.unwrap();
            let chosen = matches!(sections.place("a.o", b".text", 0), Some(Place::Into { name, .. }) if name == b".chosen");
            assert_eq!(chosen, expected, "lld={lld}, {body}");
        }
    }
}

/// Inside an output section GNU ld 2.44 and LLD 23 both keep `/*` within a
/// filename or section-pattern token (`a.o/*x*/` is one pattern, matching no
/// file); only a `/*` that starts a token opens a comment.
#[test]
fn comment_openers_inside_selector_tokens_stay_in_the_pattern() {
    for lld in [false, true] {
        for (selector, expected) in [
            ("a.o(.text)", true),
            ("a.o/*x*/(.text)", false),
            ("a.o /*x*/(.text)", true),
            ("*/*x*/(.text)", false),
            ("* /*x*/ (.text)", true),
            ("*(.text/*x*/)", false),
            ("*(.text /*x*/)", true),
            ("*(/*x*/.text)", true),
            ("*(.te/*x*/xt)", false),
            ("*(.text/*x*/ .data)", false),
            ("*/*(.text)", false),
            ("*a.o/*x*/(.text)", false),
            ("*(SORT(.text/*x*/))", false),
            ("*(SORT(.text /*x*/))", true),
            ("KEEP(a.o/*x*/(.text))", false),
            ("KEEP(*(.text/*x*/))", false),
        ] {
            let script = format!("SECTIONS {{ .chosen : {{ {selector} }} }}");
            let sections = parse_linking_bytes_for(script.as_bytes(), None, false, lld)
                .unwrap_or_else(|error| panic!("lld={lld} {selector}: {error}"))
                .sections
                .unwrap();
            let chosen = matches!(
                sections.place("a.o", b".text", 0),
                Some(Place::Into { name, .. }) if name == b".chosen"
            );
            assert_eq!(chosen, expected, "lld={lld} {selector}");
        }
    }
}
