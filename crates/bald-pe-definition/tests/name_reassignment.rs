mod common;
use bald_pe_definition::parse_module_definition;

#[test]
fn lld_replaces_or_clears_every_module_declaration() {
    for first in ["LIBRARY", "NAME"] {
        for second in ["LIBRARY", "NAME"] {
            for name in ["first", "second", ""] {
                let text = format!("{first} first\n{second} {name}\nEXPORTS foo\n");
                let def = parse_module_definition("test.def", text.as_bytes(), false).unwrap();
                assert_eq!(
                    def.name.as_ref().map(|s| s.to_string()).as_deref(),
                    if name.is_empty() { None } else { Some(name) }
                );
                assert_eq!(def.library, second == "LIBRARY");
                assert_eq!(
                    def.image_name(false, true).map(|s| s.to_string()),
                    if name.is_empty() {
                        None
                    } else {
                        Some(format!("{name}.dll"))
                    }
                );
                assert_eq!(common::specs(&def.exports), ["foo"]);
            }
        }
    }
}
#[test]
fn lld_separators_preserve_identity_bytes() {
    for edge in ["\u{a0}", "\u{2003}"] {
        let text = format!("EXPORTS\n{edge}pub{edge}=foo{edge}\n");
        let def = parse_module_definition("test.def", text.as_bytes(), false).unwrap();
        assert_eq!(
            common::specs(&def.exports),
            [format!("{edge}pub{edge}=foo{edge}")]
        );
    }
    for sep in [" ", "\t", "\u{b}"] {
        let text = format!("EXPORTS\na{sep}b=foo\n");
        assert_eq!(
            common::specs(
                &parse_module_definition("test.def", text.as_bytes(), false)
                    .unwrap()
                    .exports
            ),
            ["a", "b=foo"]
        );
    }
    for byte in ["\u{b}", "\u{c}"] {
        let text = format!("EXPORTS\n\"a{byte}b\"=foo\n");
        assert_eq!(
            common::specs(
                &parse_module_definition("test.def", text.as_bytes(), false)
                    .unwrap()
                    .exports
            ),
            [format!("a{byte}b=foo")]
        );
    }
}
#[test]
fn gnu_replaces_names_but_rejects_missing_operands() {
    let def =
        parse_module_definition("test.def", b"LIBRARY first\nLIBRARY second\n", true).unwrap();
    assert_eq!(def.name.as_ref().unwrap(), "second");
    for keyword in ["LIBRARY", "NAME"] {
        let text = format!("LIBRARY first\n{keyword}\nEXPORTS\nfoo\n");
        assert!(parse_module_definition("test.def", text.as_bytes(), true).is_err());
    }
}

#[test]
fn gnu_preserves_multiline_names_and_splits_vt_ff() {
    let def = parse_module_definition(
        "test.def",
        "EXPORTS\n\"a\r\nb\"=foo\na\u{b}b=foo\na\u{c}b=foo\n".as_bytes(),
        true,
    )
    .unwrap();
    assert_eq!(
        common::specs(&def.exports),
        ["a\r\nb=foo", "a", "b=foo", "a", "b=foo"]
    );
}

#[test]
fn form_feed_is_skipped_only_before_a_token() {
    let def = parse_module_definition("test.def", b"EXPORTS\n\x0cpub\x0c=foo\n", false).unwrap();
    assert_eq!(common::specs(&def.exports), ["pub\x0c=foo"]);
}

#[test]
fn quoted_empty_module_names_clear_prior_identity() {
    for first in ["", "LIBRARY old\n"] {
        for kind in ["LIBRARY", "NAME"] {
            let text = format!("{first}{kind} \"\"\nEXPORTS foo\n");
            let def = parse_module_definition("test.def", text.as_bytes(), false).unwrap();
            assert_eq!(def.image_name(false, true).map(|s| s.to_string()), None);
        }
    }
}
