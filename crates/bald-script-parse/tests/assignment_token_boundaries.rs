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

/// In an output section a statement starts with a filename token, which
/// takes `=` and most operator bytes: GNU ld 2.44 reads `foo=7;` as the file
/// `foo=7` ("cannot find foo=7") and LLD 23 as a file pattern matching
/// nothing; neither defines `foo`. GNU ld also needs the operator to end
/// its own token (`foo =7;` names the file `foo`), which LLD does not.
#[test]
fn output_section_assignments_follow_the_filename_lexer() {
    // (statement, GNU assigns, LLD assigns), each checked against both
    // reference linkers.
    for (statement, gnu, lld) in [
        ("foo=7;", false, false),
        ("foo= 7;", false, false),
        ("foo=-7;", false, false),
        ("foo =7;", false, true),
        ("foo = 7;", true, true),
        ("foo = -7;", true, true),
        ("foo =(7);", true, true),
        ("foo /* x */ = 7;", true, true),
        ("\"foo\"=7;", false, true),
        ("\"foo\" = 7;", true, true),
        ("foo+=7;", false, false),
        ("foo +=7;", false, true),
        ("foo += 7;", true, true),
        ("foo^=7;", false, false),
        ("foo ^=7;", false, true),
        ("foo ^= 7;", true, true),
        ("foo*=7;", false, false),
        ("foo *= 7;", true, true),
        ("foo&=7;", true, true),
        ("foo |=7;", true, true),
        ("foo<<=1;", true, true),
    ] {
        for (frontend, assigns) in [(false, gnu), (true, lld)] {
            let text = format!("SECTIONS {{ .text : {{ *(.text) {statement} }} }}");
            let defined = parse_linking_for(&text, None, false, frontend).is_ok_and(|script| {
                script
                    .sections
                    .unwrap()
                    .symbols()
                    .iter()
                    .any(|symbol| symbol.0 == b"foo")
            });
            assert_eq!(defined, assigns, "lld={frontend}: {text}");
        }
    }
}
