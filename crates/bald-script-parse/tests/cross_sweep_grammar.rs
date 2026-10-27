use bald_script_expr::Expr;
use bald_script_parse::{parse_linking_for, parse_with};
use bald_script_sections::{Command, SecCommand};

#[test]
fn lowercase_header_name_is_a_symbol() {
    for lld in [false, true] {
        let parsed = parse_linking_for(
            "SECTIONS { x = sizeof_headers; y = SIZEOF_HEADERS; }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = parsed.sections.unwrap();
        let Command::Assign(x) = &sections.commands()[0] else {
            panic!()
        };
        let Command::Assign(y) = &sections.commands()[1] else {
            panic!()
        };
        assert_eq!(x.expr, Expr::Sym("sizeof_headers".into()));
        assert_eq!(y.expr, Expr::SizeOfHeaders);
    }
}

#[test]
fn sections_commands_leave_semicolons_to_the_enclosing_grammar() {
    for lld in [false, true] {
        for statement in ["ASSERT(1, \"ok\")", "ENTRY(start)", "INCLUDE child"] {
            for suffix in ["", ";"] {
                let source = format!("SECTIONS {{ {statement}{suffix} .text : {{ BYTE(1) }} }}");
                let load = |_: &std::path::Path| Ok(Vec::new());
                let result = if lld {
                    parse_linking_for(&source, Some(&load), false, lld)
                } else {
                    parse_with(&source, Some(&load))
                };
                assert_eq!(
                    result.is_ok(),
                    suffix.is_empty() && (!lld || !statement.starts_with("ENTRY")),
                    "lld={lld}: {source}: {result:?}"
                );
            }
        }
        for suffix in ["", ";"] {
            let source = format!("SECTIONS {{ .text : {{ ASSERT(1, \"ok\"){suffix} BYTE(1) }} }}");
            assert_eq!(
                parse_linking_for(&source, None, false, lld).is_ok(),
                lld || suffix == ";"
            );
        }
    }
}

#[test]
fn phdr_names_are_reference_keywords_or_numeric_values() {
    for lld in [false, true] {
        for (name, valid) in [
            ("PT_GNU_SFRAME", false),
            ("0x6474e554", true),
            ("PT_GNU_PROPERTY", true),
        ] {
            let source = format!("PHDRS {{ p {name}; }} SECTIONS {{ .text : {{ BYTE(1) }} :p }}");
            assert_eq!(parse_linking_for(&source, None, false, lld).is_ok(), valid);
        }
    }
}

#[test]
fn bare_filename_wrappers_follow_frontend_grammar() {
    for lld in [false, true] {
        for selector in ["KEEP(*)", "KEEP(a.o)", "SORT(*)", "SORT_NONE(a.o)"] {
            let source = format!("SECTIONS {{ .text : {{ {selector} }} }}");
            let valid = selector.starts_with("KEEP") && !lld;
            assert_eq!(
                parse_linking_for(&source, None, false, lld).is_ok(),
                valid,
                "lld={lld}: {source}"
            );
        }
        let parsed =
            parse_linking_for("SECTIONS { .text : { KEEP(*(.text)) } }", None, false, lld).unwrap();
        let Command::Output(out) = &parsed.sections.as_ref().unwrap().commands()[0] else {
            panic!()
        };
        assert!(matches!(&out.body[0], SecCommand::Input(spec) if spec.keep));
    }
}
