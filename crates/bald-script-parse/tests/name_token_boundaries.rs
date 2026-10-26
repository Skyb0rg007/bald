use bald_script_parse::parse_linking_for;

#[test]
fn gnu_name_punctuation_requires_a_name_before_it_or_quotes() {
    for prefix in [",", ":", "="] {
        let name = format!("{prefix}ram");
        for token in [name.clone(), format!("\"{name}\"")] {
            let quoted = token.starts_with('"');
            let declaration = format!("MEMORY {{ {token} : ORIGIN = 1, LENGTH = 2 }}");
            assert_eq!(
                parse_linking_for(&declaration, None, false, false).is_ok(),
                quoted,
                "{declaration}"
            );
            let declaration = format!("MEMORY {{ \"{name}\" : ORIGIN = 1, LENGTH = 2 }} ");
            for consumer in [
                format!("SECTIONS {{ .x : {{ BYTE(1) }} >{token} }}"),
                format!("x = ORIGIN({token});"),
                format!("x = LENGTH({token});"),
            ] {
                let script = declaration.clone() + &consumer;
                assert_eq!(
                    parse_linking_for(&script, None, false, false).is_ok(),
                    quoted,
                    "{script}"
                );
            }
        }
    }
}

#[test]
fn alias_names_and_targets_use_frontend_script_tokens() {
    for lld in [false, true] {
        let source = "MEMORY { ram : ORIGIN = 1, LENGTH = 2 } REGION_ALIAS(bare, ram)";
        assert_eq!(parse_linking_for(source, None, false, lld).is_ok(), lld);
        for name in ["ram:leaf", "ram=leaf", ":ram", "=ram"] {
            let source = format!(
                "MEMORY {{ {name} : ORIGIN = 1, LENGTH = 2 }} REGION_ALIAS(\"chosen\", {name})"
            );
            assert_eq!(
                parse_linking_for(&source, None, false, lld).is_ok(),
                lld || !name.starts_with([':', '=']),
                "{lld}: {source}"
            );
        }
    }
    for name in ["ram,leaf", "ram,,leaf", "ram:leaf", "ram=leaf"] {
        let source = format!(
            "MEMORY {{ {name} : ORIGIN = 1, LENGTH = 2 }} REGION_ALIAS(\"chosen\", {name})"
        );
        let parsed = parse_linking_for(&source, None, false, false).unwrap();
        assert_eq!(
            parsed.sections.unwrap().region_of(b"chosen"),
            name.as_bytes()
        );
    }
}

#[test]
fn gnu_lexer_noise_changes_unquoted_identity_and_warns() {
    for (token, expected) in [
        (b"*aux".as_slice(), b"aux".as_slice()),
        (b"aux*", b"aux"),
        (b"\xffaux", b"aux"),
        (b"aux\xff", b"aux"),
        (b"\"aux\xff\"", b"aux\xff"),
    ] {
        let source = [
            b"MEMORY { ".as_slice(),
            token,
            b" : ORIGIN = 1, LENGTH = 2 }",
        ]
        .concat();
        let parsed =
            bald_script_parse::parse_linking_bytes_for(&source, None, false, false).unwrap();
        assert_eq!(
            parsed.sections.unwrap().regions()[0].name.as_bytes(),
            expected
        );
        assert_eq!(
            parsed
                .warnings
                .iter()
                .any(|w| w.contains("ignoring invalid character")),
            token.first() != Some(&b'"')
        );
    }
    for token in [
        "a*ux", "123", "0x12", "$1", "$aK", "~", "/=", "o", "LENGTH", "ORIGIN",
    ] {
        assert!(
            parse_linking_for(
                &format!("MEMORY {{ {token} : ORIGIN = 1, LENGTH = 2 }}"),
                None,
                false,
                false
            )
            .is_err(),
            "{token}"
        );
    }
    for token in [
        ".", "/", "$", "_", "~aux", "$1Z", "a/=", "SORT", "REVERSE", "TYPE",
    ] {
        assert!(
            parse_linking_for(
                &format!("MEMORY {{ {token} : ORIGIN = 1, LENGTH = 2 }}"),
                None,
                false,
                false
            )
            .is_ok(),
            "{token}"
        );
    }
}

#[test]
fn gnu_alias_quote_requirement_follows_lexical_noise() {
    let source = "MEMORY { ram : ORIGIN = 1, LENGTH = 2 } REGION_ALIAS(@ \"chosen\" @, @ ram @)";
    let parsed = parse_linking_for(source, None, false, false).unwrap();
    assert_eq!(parsed.sections.unwrap().region_of(b"chosen"), b"ram");
    assert_eq!(parsed.warnings.len(), 4);
    let parsed = parse_linking_for(
        "MEMORY { *\"INCLUDE\" : ORIGIN = 1, LENGTH = 2 }",
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        parsed.sections.unwrap().regions()[0].name.as_bytes(),
        b"INCLUDE"
    );
}

#[test]
fn gnu_phdr_type_transition_preserves_expression_operators() {
    for token in ["a*", "a?"] {
        assert!(
            parse_linking_for(
                &format!("MEMORY {{ {token} : ORIGIN = 1, LENGTH = 2 }}"),
                None,
                false,
                false
            )
            .is_ok()
        );
        assert!(
            parse_linking_for(
                &format!("PHDRS {{ {token} PT_LOAD; }} SECTIONS {{ .x : {{ BYTE(1) }} }}"),
                None,
                false,
                false
            )
            .is_err()
        );
        assert!(
            parse_linking_for(
                &format!("PHDRS {{ \"{token}\" PT_LOAD; }} SECTIONS {{ .x : {{ BYTE(1) }} }}"),
                None,
                false,
                false
            )
            .is_ok()
        );
    }
    let source = b"PHDRS { a\xff PT_LOAD; } SECTIONS { .x : { BYTE(1) } }";
    let parsed = bald_script_parse::parse_linking_bytes_for(source, None, false, false).unwrap();
    assert_eq!(parsed.sections.unwrap().phdrs()[0].name.as_bytes(), b"a");
    assert_eq!(parsed.warnings.len(), 1);
}
