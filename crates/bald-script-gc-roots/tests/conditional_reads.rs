//! Demand collection must not open a GNU PROVIDE through a provably dead arm.
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_gc_roots::script_reads;
use bald_script_sections::{Command, OutputSection, SecCommand, Sections};

fn assignment(id: usize, name: &str, expr: Expr, provide: bool) -> Assign {
    Assign {
        wrapped_name: None,
        id: AssignId::from_usize_unchecked(id),
        name: name.into(),
        expr,
        provide,
        overlay_boundary: false,
        hidden: false,
    }
}

fn body(expression: Expr) -> OutputSection {
    OutputSection {
        name: ".marker".into(),
        body: vec![SecCommand::Assign(assignment(0, "known", expression, false))],
        ..Default::default()
    }
}

fn script(output: OutputSection, body_first: bool) -> Sections {
    let mut sections = Sections::default();
    let use_value = Command::Assign(assignment(
        2,
        "result",
        Expr::Cond(
            Box::new(Expr::Defined("known".into())),
            Box::new(Expr::Num(1)),
            Box::new(Expr::Sym("unused".into())),
        ),
        false,
    ));
    let provide = Command::Assign(assignment(1, "unused", Expr::Num(3), true));
    sections.edit_commands(|commands| {
        if body_first {
            commands.extend([Command::Output(Box::new(output)), provide, use_value]);
        } else {
            commands.extend([provide, use_value, Command::Output(Box::new(output))]);
        }
    });
    sections
}

fn demands_unused(sections: &Sections) -> bool {
    script_reads(sections).always.contains(&b"unused".as_slice())
}

#[test]
fn an_earlier_body_dot_definition_prunes_the_dead_provide_read() {
    assert!(!demands_unused(&script(body(Expr::Dot), true)));
}

#[test]
fn an_earlier_body_absolute_definition_prunes_the_dead_provide_read() {
    assert!(!demands_unused(&script(body(Expr::Absolute(Box::new(Expr::Dot))), true)));
}

#[test]
fn an_earlier_body_alias_definition_prunes_the_dead_provide_read() {
    let mut output = body(Expr::Dot);
    let SecCommand::Assign(first) = &mut output.body[0] else { unreachable!() };
    first.name = "earlier".into();
    output.body.push(SecCommand::Assign(assignment(3, "known", Expr::Sym("earlier".into()), false)));
    assert!(!demands_unused(&script(output, true)));
}

#[test]
fn an_earlier_body_max_definition_prunes_the_dead_provide_read() {
    let expression = Expr::Max(
        Box::new(Expr::Max(Box::new(Expr::Dot), Box::new(Expr::Min(Box::new(Expr::Dot), Box::new(Expr::Dot))))),
        Box::new(Expr::Num(1)),
    );
    assert!(!demands_unused(&script(body(expression), true)));
}

#[test]
fn late_provided_unknown_and_self_read_definitions_remain_uncertain() {
    assert!(demands_unused(&script(body(Expr::Dot), false)));
    let mut provided = body(Expr::Num(1));
    let SecCommand::Assign(assignment) = &mut provided.body[0] else { unreachable!() };
    assignment.provide = true;
    assert!(demands_unused(&script(provided, true)));
    for unknown in ["input_definition", "known"] {
        assert!(demands_unused(&script(body(Expr::Sym(unknown.into())), true)));
    }
}

#[test]
fn conditional_and_reordered_descriptions_remain_uncertain() {
    let mut constrained = body(Expr::Dot);
    constrained.only_if_write = Some(true);
    let mut overwrite = body(Expr::Dot);
    overwrite.overwrite = true;
    let mut ordering = body(Expr::Dot);
    ordering.ordering_fragment = true;
    let mut overlay = body(Expr::Dot);
    overlay.overlay = Some(0);
    let mut class = body(Expr::Dot);
    class.class_reference = true;
    let mut special = body(Expr::Dot);
    special.special = true;
    for output in [constrained, overwrite, ordering, overlay, class, special] {
        assert!(demands_unused(&script(output, true)));
    }
    let mut reordered = script(body(Expr::Dot), true);
    reordered.match_source_order = true;
    assert!(demands_unused(&reordered));
}

#[test]
fn lld_keeps_its_eager_reads() {
    let mut lld = script(body(Expr::Dot), true);
    lld.lld = true;
    assert!(demands_unused(&lld));
}

#[test]
fn an_absent_script_name_is_not_proven_absent_from_the_inputs() {
    let mut sections = script(body(Expr::Dot), true);
    sections.edit_commands(|commands| {
        let Command::Assign(assignment) = &mut commands[2] else { unreachable!() };
        assignment.expr = Expr::Cond(
            Box::new(Expr::Defined("nosuch".into())),
            Box::new(Expr::Sym("unused".into())),
            Box::new(Expr::Num(0)),
        );
    });
    assert!(demands_unused(&sections));
}

fn nested_absent_guard() -> Sections {
    let mut sections = script(body(Expr::Dot), true);
    sections.edit_commands(|commands| {
        let Command::Assign(assignment) = &mut commands[2] else { unreachable!() };
        assignment.expr = Expr::Cond(
            Box::new(Expr::Defined("known".into())),
            Box::new(Expr::Min(
                Box::new(Expr::Cond(
                    Box::new(Expr::Defined("nosuch".into())),
                    Box::new(Expr::Sym("unused".into())),
                    Box::new(Expr::Num(0)),
                )),
                Box::new(Expr::Num(1)),
            )),
            Box::new(Expr::Num(9)),
        );
    });
    sections
}

#[test]
fn resolved_absence_prunes_only_the_dead_nested_value_read() {
    let sections = nested_absent_guard();
    let before = script_reads(&sections);
    assert!(before.always.contains(&b"unused".as_slice()));
    let after = bald_script_gc_roots::without_absent(&sections, &before, &|name| name == b"nosuch").unwrap();
    assert!(!after.always.contains(&b"unused".as_slice()));
    assert!(bald_script_gc_roots::without_absent(&sections, &before, &|_| false).is_none());
}

#[test]
fn input_demand_added_by_the_caller_survives_guard_refinement() {
    let sections = nested_absent_guard();
    let mut before = script_reads(&sections);
    before.always.push(b"unused");
    let after = bald_script_gc_roots::without_absent(&sections, &before, &|name| name == b"nosuch").unwrap();
    assert!(after.always.contains(&b"unused".as_slice()));
}

#[test]
fn a_later_script_definition_or_provide_is_not_an_absent_input_name() {
    for provide in [false, true] {
        let mut sections = nested_absent_guard();
        sections.edit_commands(|commands| {
            commands.push(Command::Assign(assignment(3, "nosuch", Expr::Num(1), provide)));
        });
        assert!(bald_script_gc_roots::without_absent(&sections, &script_reads(&sections), &|_| true).is_none());
    }
}

#[test]
fn lld_and_replayed_order_do_not_use_the_gnu_absence_proof() {
    for lld in [false, true] {
        let mut sections = nested_absent_guard();
        sections.lld = lld;
        sections.match_source_order = !lld;
        assert!(bald_script_gc_roots::without_absent(&sections, &script_reads(&sections), &|_| true).is_none());
    }
}

#[test]
fn a_provider_rhs_can_drop_an_absent_guard_without_dropping_its_demand() {
    let mut sections = nested_absent_guard();
    sections.edit_commands(|commands| {
        let Command::Assign(assignment) = &mut commands[2] else { unreachable!() };
        assignment.provide = true;
    });
    let before = script_reads(&sections);
    let after = bald_script_gc_roots::without_absent(&sections, &before, &|name| name == b"nosuch").unwrap();
    let old = before.provides.iter().find(|(name, _)| *name == b"result").unwrap();
    let new = after.provides.iter().find(|(name, _)| *name == b"result").unwrap();
    assert!(old.1.contains(&b"unused".as_slice()));
    assert!(!new.1.contains(&b"unused".as_slice()));
}

fn numeric_cli_guard(before: bool) -> Sections {
    let mut sections = nested_absent_guard();
    sections.edit_commands(|commands| {
        let cli = Command::Assign(assignment(3, "nosuch", Expr::Num(1), false));
        if before {
            commands.insert(0, cli);
        } else {
            commands.push(cli);
        }
    });
    sections.cli_defined.command(if before { 0 } else { 3 });
    sections.cli_defined.set_positions(if before { vec![0, 1, 1, 1] } else { vec![0, 0, 0, 1] });
    sections
}

#[test]
fn numeric_cli_definitions_follow_the_recorded_command_order() {
    for before in [false, true] {
        let sections = numeric_cli_guard(before);
        let reads = script_reads(&sections);
        let refined = bald_script_gc_roots::without_absent(&sections, &reads, &|name| name == b"nosuch");
        let after = refined.as_ref().unwrap_or(&reads);
        assert_eq!(after.always.contains(&b"unused".as_slice()), before);
    }
}

#[test]
fn a_real_input_definition_still_blocks_the_late_cli_absence_proof() {
    let sections = numeric_cli_guard(false);
    let reads = script_reads(&sections);
    assert!(reads.always.contains(&b"unused".as_slice()));
    assert!(bald_script_gc_roots::without_absent(&sections, &reads, &|_| false).is_none());
}

#[test]
fn incomplete_cli_coordinates_and_nonnumeric_writes_remain_uncertain() {
    for case in ["missing", "incomplete", "alias", "provide", "ordinary-script"] {
        let mut sections = numeric_cli_guard(false);
        match case {
            "missing" => sections.cli_defined = Default::default(),
            "incomplete" => sections.cli_defined.set_positions(vec![0, 0, 0]),
            "alias" | "provide" => sections.edit_commands(|commands| {
                let Command::Assign(last) = &mut commands[3] else { unreachable!() };
                if case == "alias" {
                    last.expr = Expr::Sym("target".into());
                } else {
                    last.provide = true;
                }
            }),
            "ordinary-script" => {
                sections.cli_defined = Default::default();
                sections.cli_defined.set_positions(vec![0, 0, 0, 1]);
            }
            _ => unreachable!(),
        }
        assert!(
            bald_script_gc_roots::without_absent(&sections, &script_reads(&sections), &|_| true).is_none(),
            "{case}"
        );
    }
}
