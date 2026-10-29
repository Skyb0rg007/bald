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
    let insert = layout.insert_groups().next().unwrap().1;
    let cli = layout.insert_trailing();
    assert_eq!(insert, 0..1);
    assert_eq!(cli, 1..2);
    for (range, expected) in [(insert, 5), (cli, 256)] {
        let [Command::Assign(assignment)] = &layout.commands()[range] else {
            panic!()
        };
        assert_eq!(assignment.expr, bald_script_expr::Expr::Num(expected));
    }
}
