use bald_script_parse::parse_linking_for;

fn source(statement: &str, inside_sections: bool) -> String {
    if inside_sections {
        format!("SECTIONS {{ . = 0x400000; {statement} .text : {{ *(.text) }} }}")
    } else {
        format!("{statement} SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} }}")
    }
}

#[test]
fn script_assignments_require_a_complete_name_token() {
    for lld in [false, true] {
        for inside in [false, true] {
            for (statement, accepted) in [
                ("foo=7;", false),
                ("foo= 7;", false),
                ("foo =7;", true),
                ("foo = 7;", true),
                ("foo/* x */=7;", false),
                ("foo/* x */ =7;", false),
                ("foo /* x */=7;", true),
                ("foo /*x*/ =7;", true),
                ("foo#x\n=7;", true),
                ("foo #x\n=7;", true),
                ("\"foo\"=7;", true),
                ("\"foo\"/* x */=7;", true),
                ("\"foo\"#x\n=7;", true),
                ("foo =3; foo+=7;", false),
                ("foo =3; foo-=7;", false),
                ("foo =3; foo +=7;", true),
                ("foo =3; foo -=7;", true),
                ("foo =3; \"foo\"+=7;", true),
                ("foo =3; \"foo\" +=7;", true),
            ] {
                let text = source(statement, inside);
                let parsed = parse_linking_for(&text, None, false, lld);
                assert_eq!(parsed.is_ok(), accepted, "lld={lld}: {text}");
                if accepted {
                    assert!(
                        parsed
                            .unwrap()
                            .sections
                            .unwrap()
                            .symbols()
                            .iter()
                            .any(|symbol| symbol.0 == b"foo"),
                        "lld={lld}: {text}"
                    );
                }
            }
        }
    }
}

#[test]
fn location_counter_uses_the_same_script_token_boundaries() {
    for lld in [false, true] {
        for inside in [false, true] {
            for (statement, accepted) in [
                (".=0x400000;", false),
                ("./*x*/=0x400000;", false),
                (". =0x400000;", true),
                (". /*x*/=0x400000;", true),
            ] {
                let text = source(statement, inside);
                assert_eq!(
                    parse_linking_for(&text, None, false, lld).is_ok(),
                    accepted,
                    "lld={lld}: {text}"
                );
            }
        }
    }
}

#[test]
fn provide_and_hidden_keep_their_separate_assignment_grammar() {
    for lld in [false, true] {
        for inside in [false, true] {
            for statement in ["PROVIDE(foo =7);", "HIDDEN(foo =7);"] {
                let text = source(statement, inside);
                assert!(
                    parse_linking_for(&text, None, false, lld).is_ok(),
                    "lld={lld}: {text}"
                );
            }
            if lld {
                for statement in ["PROVIDE(foo=7);", "HIDDEN(foo=7);"] {
                    let text = source(statement, inside);
                    assert!(parse_linking_for(&text, None, false, lld).is_ok(), "{text}");
                }
            }
        }
    }
}
