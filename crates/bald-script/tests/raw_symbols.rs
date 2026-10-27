use bald_script_env::BaseEnv;
use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand};

struct Symbols;
impl BaseEnv for Symbols {
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        match name {
            b"name_\xff" => Some(17),
            b"name_\xc3" => Some(19),
            _ => None,
        }
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        0x1000
    }
    fn common_page_size(&self) -> u64 {
        0x1000
    }
}

#[test]
fn raw_assignment_and_expression_names_retain_exact_bytes() {
    for lld in [false, true] {
        for (name, value) in [(b"name_\xff".as_slice(), 17), (b"name_\xc3", 19)] {
            for body in [false, true] {
                let mut text = if body {
                    b"SECTIONS { .text : { ".to_vec()
                } else {
                    Vec::new()
                };
                text.extend(b"\"");
                text.extend(name);
                text.extend(b"\" = 7; chosen = \"");
                text.extend(name);
                text.extend(b"\"; exists = DEFINED(\"");
                text.extend(name);
                text.extend(b"\");");
                if body {
                    text.extend(b" } }");
                }
                let script = bald_script::parse_linking_bytes_for(&text, None, false, lld).unwrap();
                let sections = script.sections.unwrap();
                let assignments: Vec<_> = sections
                    .commands()
                    .iter()
                    .flat_map(|command| match command {
                        Command::Assign(a) => vec![a],
                        Command::Output(o) => o
                            .body
                            .iter()
                            .filter_map(|command| match command {
                                SecCommand::Assign(a) => Some(a),
                                SecCommand::Input(_)
                                | SecCommand::Data(_)
                                | SecCommand::Fill(_) => None,
                            })
                            .collect(),
                        Command::Discard(_) | Command::Assert(..) => Vec::new(),
                    })
                    .collect();
                assert_eq!(assignments[0].name.as_bytes(), name);
                assert_eq!(
                    bald_script_expr::eval(&assignments[1].expr, &Symbols).unwrap(),
                    value
                );
                assert!(matches!(&assignments[2].expr, Expr::Defined(n) if n.as_bytes() == name));
                assert_eq!(
                    bald_script_expr::eval(&assignments[2].expr, &Symbols).unwrap(),
                    1
                );
            }
        }
    }
}

#[test]
fn raw_entry_and_archive_root_requests_preserve_bytes() {
    for lld in [false, true] {
        let script = bald_script::parse_linking_bytes_for(
            b"ENTRY(\"name_\xff\") EXTERN(\"name_\xc3\" \"name_\xff\")",
            None,
            false,
            lld,
        )
        .unwrap();
        assert_eq!(script.entry.as_deref(), Some(b"name_\xff".as_slice()));
        assert_eq!(
            script
                .externs
                .iter()
                .map(|name| name.as_bytes())
                .collect::<Vec<_>>(),
            [b"name_\xc3".as_slice(), b"name_\xff"]
        );
    }
}

#[test]
fn next_raw_assignment_is_not_decoded_by_section_trailer_lookahead() {
    for lld in [false, true] {
        for separator in [b"".as_slice(), b" ", b"\n"] {
            let mut text = b"SECTIONS { .payload : { BYTE(7) }".to_vec();
            text.extend(separator);
            text.extend(b"\"made_\xff\" = 17; chosen = \"made_\xff\"; }");
            let script = bald_script::parse_linking_bytes_for(&text, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            let Command::Assign(assignment) = &sections.commands()[1] else {
                panic!("missing assignment");
            };
            assert_eq!(assignment.name.as_bytes(), b"made_\xff");
        }
    }
}
