use bald_script_expr::{ConstEnv, Expr, eval};
use bald_script_parse::parse_linking_bytes_for;
use bald_script_sections::{Command, SecCommand};

#[test]
fn assert_messages_are_bytes_in_every_context_and_truth_value() {
    for lld in [false, true] {
        for condition in [0, 1] {
            let assertion = format!("ASSERT({condition}, \"").into_bytes();
            let assertion = [assertion.as_slice(), b"raw\xff\x80\xc3\")"].concat();
            let source = [
                assertion.as_slice(),
                b"; SECTIONS { .data : { ",
                &assertion,
                b"; chosen = ",
                &assertion,
                b"; } }",
            ]
            .concat();
            let script = parse_linking_bytes_for(&source, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            let Command::Assert(_, message) = &sections.commands()[0] else {
                panic!()
            };
            assert_eq!(message.as_bytes(), b"raw\xff\x80\xc3");
            let Command::Output(output) = &sections.commands()[1] else {
                panic!()
            };
            let SecCommand::Assign(assignment) = &output.body[1] else {
                panic!()
            };
            let Expr::Assert(_, message) = &assignment.expr else {
                panic!()
            };
            assert_eq!(message.as_bytes(), b"raw\xff\x80\xc3");
            let result = eval(
                &assignment.expr,
                &ConstEnv {
                    lld,
                    max_page_size: 0,
                    common_page_size: 0,
                },
            );
            if condition == 0 {
                assert_eq!(
                    result.unwrap_err().display_bytes().unwrap(),
                    b"raw\xff\x80\xc3"
                );
            } else {
                assert!(result.is_ok());
            }
        }
    }
}
