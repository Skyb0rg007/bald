use bald_script_expr::Expr;
use bald_script_parse::parse_linking_bytes_for;
use bald_script_sections::Command;

#[test]
fn gnu_region_and_alias_bytes_remain_distinct_from_utf8_decoys() {
    for name in [
        b"r\xff".as_slice(),
        b"r\xfe",
        b"r\xc3",
        b"r\xef\xbf\xbd",
        b"ram",
    ] {
        for include in [false, true] {
            let declaration = [
                b"MEMORY { \"".as_slice(), name,
                b"\" : ORIGIN = 0x400000, LENGTH = 0x10000 replacement : ORIGIN = 0x600000, LENGTH = 0x20000 } REGION_ALIAS(\"a\xff\", \"",
                name, b"\") SECTIONS { .text : { *(.text) } >\"a\xff\" AT>\"",
                name, b"\" } chosen = ORIGIN(\"a\xff\") + LENGTH(\"", name, b"\");",
            ].concat();
            let load = |_: &std::path::Path| Ok(declaration.clone());
            let source = if include {
                b"INCLUDE child.ld".as_slice()
            } else {
                &declaration
            };
            let parsed = parse_linking_bytes_for(source, Some(&load), false, false).unwrap();
            let sections = parsed.sections.unwrap();
            assert_eq!(sections.regions()[0].name.as_bytes(), name);
            assert_eq!(sections.region_of(b"a\xff"), name);
            assert_ne!(sections.region_of(b"a\xff"), b"replacement");
            let output = sections
                .commands()
                .iter()
                .find_map(|c| match c {
                    Command::Output(output) => Some(output),
                    Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
                })
                .unwrap();
            assert_eq!(output.region.as_deref(), Some(b"a\xff".as_slice()));
            assert_eq!(output.lma_region.as_deref(), Some(name));
            let expression = &sections.effective_assignments().last().unwrap().expr;
            assert!(expression.any(&|e| matches!(e, Expr::Origin(n) if n.as_bytes() == b"a\xff")));
            assert!(expression.any(&|e| matches!(e, Expr::Length(n) if n.as_bytes() == name)));
        }
    }
}

#[test]
fn declaration_quotes_and_keyword_names_follow_the_frontend() {
    for lld in [false, true] {
        let source = b"MEMORY { ram : ORIGIN = 1, LENGTH = 9 \"ram\" : ORIGIN = 2, LENGTH = 8 \"INCLUDE\" : ORIGIN = 3, LENGTH = 7 } SECTIONS { .text : { *(.text) } >\"ram\" }";
        let parsed = parse_linking_bytes_for(source, None, false, lld).unwrap();
        let sections = parsed.sections.unwrap();
        if lld {
            assert_eq!(sections.regions().len(), 3);
            assert_eq!(sections.regions()[0].name.as_bytes(), b"ram");
            assert_eq!(sections.regions()[1].name.as_bytes(), b"\"ram\"");
            assert_eq!(sections.regions()[2].name.as_bytes(), b"\"INCLUDE\"");
        } else {
            assert_eq!(sections.regions().len(), 2);
            assert_eq!(sections.regions()[0].origin, Expr::Num(2));
            assert_eq!(sections.regions()[1].name.as_bytes(), b"INCLUDE");
        }
        let Command::Output(output) = &sections.commands()[0] else {
            panic!("output")
        };
        assert_eq!(output.region.as_deref(), Some(b"ram".as_slice()));
    }
}

#[test]
fn gnu_declarations_preserve_script_mode_punctuation() {
    for name in [b"ram,".as_slice(), b"r:", b"r="] {
        let text = [
            b"MEMORY { ".as_slice(),
            name,
            b" : ORIGIN = 0x400000, LENGTH = 0x10000 }",
        ]
        .concat();
        let parsed = parse_linking_bytes_for(&text, None, false, false).unwrap();
        assert_eq!(parsed.sections.unwrap().regions()[0].name.as_bytes(), name);
    }
    assert!(
        parse_linking_bytes_for(
            b"MEMORY { ram: ORIGIN = 0, LENGTH = 1 }",
            None,
            false,
            false
        )
        .is_err()
    );
    assert!(
        parse_linking_bytes_for(b"MEMORY { ram: ORIGIN = 0, LENGTH = 1 }", None, false, true)
            .is_err()
    );
}
