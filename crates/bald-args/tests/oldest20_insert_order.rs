use bald_args::parse;
use bald_script_sections::Command;
use std::ops::ControlFlow;

#[test]
fn numeric_gnu_insert_definitions_follow_command_line() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("insert.ld");
    std::fs::write(&script, "SECTIONS { marker = 5; } INSERT AFTER .text;").unwrap();
    let ControlFlow::Continue(mut args) =
        parse(["-T", script.to_str().unwrap(), "--defsym=marker=256", "a.o"].into_iter()).unwrap()
    else {
        panic!()
    };
    bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, Vec::new()).unwrap();
    let layout = args.elf.script.script_sections.as_ref().unwrap();
    assert_eq!(layout.insert_groups().next().unwrap().1, 1..2);
    assert!(layout.insert_trailing().is_empty());
    for (index, expected) in [(0, 256), (1, 5)] {
        let Command::Assign(assignment) = &layout.commands()[index] else {
            panic!()
        };
        assert_eq!(assignment.expr, bald_script_expr::Expr::Num(expected));
    }
}
