use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand};

#[test]
fn raw_section_names_remain_distinct_from_unicode_decoys() {
    for lld in [false, true] {
        for name in [b".raw_\xff".as_slice(), b".raw_\xc3", ".raw_�".as_bytes()] {
            let mut text = b"SECTIONS { \"".to_vec();
            text.extend(name);
            text.extend(b"\" : { *(\"");
            text.extend(name);
            text.extend(b"\") } chosen = SIZEOF(\"");
            text.extend(name);
            text.extend(b"\"); } ");
            let script = bald_script::parse_linking_bytes_for(&text, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            let Command::Output(output) = &sections.commands[0] else {
                panic!("missing output");
            };
            assert_eq!(output.name.as_bytes(), name);
            let SecCommand::Input(input) = &output.body[0] else {
                panic!("missing input");
            };
            assert!(input.sections[0].matches(name));
            assert!(!input.sections[0].matches(b".raw_other"));
            let Command::Assign(assignment) = &sections.commands[1] else {
                panic!("missing query");
            };
            let Expr::SizeOf(query) = &assignment.expr else {
                panic!("wrong query");
            };
            assert_eq!(query.as_bytes(), name);
        }
    }
}
