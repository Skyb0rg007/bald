use bald_script_parse::parse_linking_for;

fn script(context: &str, statement: &str) -> String {
    match context {
        "top" => format!("{statement} SECTIONS {{ .text 0x400000 : {{ BYTE(1) }} }}"),
        "sections" => format!("SECTIONS {{ .text 0x400000 : {{ BYTE(1) }} {statement} }}"),
        "body" => format!("SECTIONS {{ .text 0x400000 : {{ BYTE(1) {statement} }} }}"),
        "overlay" => {
            format!("SECTIONS {{ OVERLAY 0x400000 : {{ .text {{ BYTE(1) }} }} {statement} }}")
        }
        _ => unreachable!(),
    }
}

#[test]
fn script_assignments_need_a_semicolon_in_each_statement_context() {
    for lld in [false, true] {
        for context in ["top", "sections", "body", "overlay"] {
            for statement in ["foo = 7", ". = . + 1", "foo = 3; foo += 1"] {
                for suffix in ["", "\n", ";", "\n;"] {
                    let text = script(context, &format!("{statement}{suffix}"));
                    assert_eq!(
                        parse_linking_for(&text, None, false, lld).is_ok(),
                        suffix.contains(';'),
                        "lld={lld} {text}"
                    );
                }
            }
        }
    }
}

#[test]
fn provide_and_hidden_need_their_outer_statement_terminator() {
    for lld in [false, true] {
        for context in ["top", "sections", "body", "overlay"] {
            for statement in [
                "PROVIDE(foo = 7)",
                "PROVIDE_HIDDEN(foo = 7)",
                "HIDDEN(foo = 7)",
            ] {
                for suffix in ["", ";"] {
                    let text = script(context, &format!("{statement}{suffix}"));
                    assert_eq!(
                        parse_linking_for(&text, None, false, lld).is_ok(),
                        suffix == ";",
                        "lld={lld} {text}"
                    );
                }
            }
        }
    }
}

#[test]
fn lld_punctuation_names_after_overlay_remain_valid_terminated_assignments() {
    for name in [":text", "=0x90"] {
        for suffix in ["", ";"] {
            let text = script("overlay", &format!("{name} = 0x91{suffix}"));
            assert_eq!(
                parse_linking_for(&text, None, false, true).is_ok(),
                suffix == ";",
                "{text}"
            );
        }
    }
}

#[test]
fn gnu_comma_assignment_terminators_follow_the_statement_context() {
    for lld in [false, true] {
        for context in ["top", "sections", "body", "overlay"] {
            for statement in ["foo = 7,", ". = . + 1,", "foo = 3; foo += 1,"] {
                let text = script(context, statement);
                assert_eq!(
                    parse_linking_for(&text, None, false, lld).is_ok(),
                    !lld,
                    "lld={lld} {text}"
                );
            }
            for kind in ["PROVIDE", "PROVIDE_HIDDEN", "HIDDEN"] {
                let text = script(context, &format!("{kind}(foo = 7),"));
                assert_eq!(
                    parse_linking_for(&text, None, false, lld).is_ok(),
                    !lld && context != "body",
                    "lld={lld} {text}"
                );
            }
        }
    }
}
