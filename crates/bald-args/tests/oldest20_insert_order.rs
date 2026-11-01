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
    let group = layout.insert_groups().next().unwrap().1;
    let assignments: Vec<_> = layout
        .commands()
        .iter()
        .enumerate()
        .filter_map(|(index, command)| {
            let Command::Assign(assignment) = command else {
                return None;
            };
            Some((group.contains(&index), assignment.expr.clone()))
        })
        .collect();
    assert!(assignments.contains(&(true, bald_script_expr::Expr::Num(5))));
    assert!(assignments.contains(&(false, bald_script_expr::Expr::Num(256))));
}
