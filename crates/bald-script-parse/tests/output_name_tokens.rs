use bald_script_parse::parse_linking_for;

#[test]
fn output_labels_require_separate_field_colons_and_preserve_embedded_punctuation() {
    for lld in [false, true] {
        for name in [".foo", ".f:oo", ".f=oo", "a:", "a="] {
            let sections = parse_linking_for(
                &format!("SECTIONS {{ {name} :{{ BYTE(1) }} }}"),
                None,
                false,
                lld,
            )
            .unwrap()
            .sections
            .unwrap();
            assert_eq!(sections.names().collect::<Vec<_>>(), [name.as_bytes()]);
        }
        assert!(parse_linking_for("SECTIONS { .foo:{ BYTE(1) } }", None, false, lld).is_err());
        for name in ["123", "o", "LENGTH"] {
            assert_eq!(
                parse_linking_for(
                    &format!("SECTIONS {{ {name} : {{ BYTE(1) }} }}"),
                    None,
                    false,
                    lld
                )
                .is_ok(),
                lld
            );
            assert!(
                parse_linking_for(
                    &format!("SECTIONS {{ \"{name}\" : {{ BYTE(1) }} }}"),
                    None,
                    false,
                    lld
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn first_output_and_overlay_member_labels_use_their_name_token_widths() {
    for lld in [false, true] {
        for name in [":aux", "=aux", ","] {
            for quoted in [false, true] {
                let token = if quoted {
                    format!("\"{name}\"")
                } else {
                    name.to_owned()
                };
                for body in [
                    format!("{token} : {{ BYTE(1) }}"),
                    format!("OVERLAY 0x500000 : {{ {token} {{ BYTE(1) }} }}"),
                ] {
                    let result =
                        parse_linking_for(&format!("SECTIONS {{ {body} }}"), None, false, lld);
                    assert_eq!(result.is_ok(), lld || quoted, "lld={lld}: {body}");
                    if let Ok(script) = result {
                        assert_eq!(
                            script.sections.unwrap().names().collect::<Vec<_>>(),
                            [name.as_bytes()]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn gnu_ignored_prefixes_preserve_warning_and_quoted_name_identity() {
    for prefix in ['*', '?', '[', ']'] {
        for lld in [false, true] {
            for quoted in [false, true] {
                let name = format!("{prefix}aux");
                let token = if quoted {
                    format!("\"{name}\"")
                } else {
                    name.clone()
                };
                for body in [
                    format!("{token} : {{ BYTE(1) }}"),
                    format!("OVERLAY 0x500000 : {{ {token} {{ BYTE(1) }} }}"),
                ] {
                    let script =
                        parse_linking_for(&format!("SECTIONS {{ {body} }}"), None, false, lld)
                            .unwrap();
                    let ignored = !lld && !quoted;
                    assert_eq!(script.warnings.len(), usize::from(ignored));
                    assert_eq!(script.has_invalid_characters, ignored);
                    let expected = if ignored {
                        b"aux".as_slice()
                    } else {
                        name.as_bytes()
                    };
                    assert_eq!(
                        script.sections.unwrap().names().collect::<Vec<_>>(),
                        [expected]
                    );
                }
            }
        }
    }
}

#[test]
fn lexical_noise_before_structural_end_tokens_is_not_an_extra_label() {
    for text in [
        "*",
        "SECTIONS { * }",
        "SECTIONS { OVERLAY 0x500000 : { * } }",
        "SECTIONS {} *",
        "* SECTIONS {}",
    ] {
        let script = parse_linking_for(text, None, false, false).unwrap();
        assert_eq!(script.warnings.len(), 1, "{text}");
        assert!(script.has_invalid_characters);
        assert!(
            parse_linking_for(text, None, false, true).is_err(),
            "{text}"
        );
    }
}

#[test]
fn command_probes_borrow_the_original_source_without_an_owned_name() {
    use bald_script_parse_state::{Parser, State};
    for lld in [false, true] {
        for (source, expected) in [
            (b"ordinary = 7;".as_slice(), b"ordinary".as_slice()),
            (b"\"quoted=name\" =7;", b"quoted=name"),
        ] {
            let mut state = State {
                lld,
                ..State::default()
            };
            let mut parser = Parser {
                src: source,
                pos: 0,
                st: &mut state,
                load: None,
                include_eof: false,
                output_address: false,
            };
            let token = parser.command_bytes().unwrap();
            assert_eq!(token, expected);
            assert!(source.as_ptr_range().contains(&token.as_ptr()));
        }
    }
}
