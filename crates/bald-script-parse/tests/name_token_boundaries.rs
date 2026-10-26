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
