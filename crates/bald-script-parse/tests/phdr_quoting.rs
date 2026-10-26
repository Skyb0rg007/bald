use bald_script_parse::parse_linking_for;

#[test]
fn phdr_attribute_quotation_follows_frontend_grammar() {
    for lld in [false, true] {
        for (attribute, gnu_accepts) in [
            ("FLAGS", true),
            ("FILEHDR", true),
            ("PHDRS", true),
            ("AT", false),
        ] {
            let operand = match attribute {
                "FLAGS" => "(5)",
                "AT" => "(0x400000)",
                _ => "",
            };
            for quoted in [false, true] {
                let token = if quoted {
                    format!("\"{attribute}\"")
                } else {
                    attribute.to_owned()
                };
                for prefix in ["", "FLAGS(5) ", "FILEHDR PHDRS "] {
                    let script = format!(
                        "PHDRS {{ text PT_LOAD {prefix} /* token */ {token}{operand}; }} SECTIONS {{ .text : {{ BYTE(1) }} :text }}"
                    );
                    let actual = parse_linking_for(&script, None, false, lld);
                    assert_eq!(
                        actual.is_ok(),
                        !quoted || (!lld && gnu_accepts),
                        "lld={lld}: {script}: {actual:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn phdr_types_preserve_quotation_before_numeric_recognition() {
    for lld in [false, true] {
        for token in ["PT_LOAD", "1", "0x1"] {
            for quoted in [false, true] {
                let token = if quoted {
                    format!("\"{token}\"")
                } else {
                    token.to_owned()
                };
                let script = format!(
                    "PHDRS {{ text /* type */ {token} FLAGS(5); }} SECTIONS {{ .text : {{ BYTE(1) }} :text }}"
                );
                let actual = parse_linking_for(&script, None, false, lld);
                assert_eq!(
                    actual.is_ok(),
                    !quoted || (!lld && token == "\"PT_LOAD\""),
                    "lld={lld}: {script}: {actual:?}"
                );
                if let Ok(script) = actual {
                    assert_eq!(script.sections.unwrap().phdrs()[0].p_type, 1);
                }
            }
        }
    }
}

#[test]
fn gnu_quoted_type_names_remain_symbolic_inside_parentheses() {
    for token in [
        "\"1\"",
        "\"0x1\"",
        "\"PT_LOAD\"",
        "\" PT_LOAD\"",
        "\"PT_LOAD \"",
    ] {
        for depth in 0..3 {
            let token = format!("{}{}{}", "(".repeat(depth), token, ")".repeat(depth));
            let script = format!(
                "PHDRS {{ text {token} FLAGS(5); }} SECTIONS {{ .text : {{ BYTE(1) }} :text }}"
            );
            let actual = parse_linking_for(&script, None, false, false);
            assert_eq!(
                actual.is_ok(),
                token.trim_matches(['(', ')']) == "\"PT_LOAD\"",
                "{script}: {actual:?}"
            );
        }
    }
}
