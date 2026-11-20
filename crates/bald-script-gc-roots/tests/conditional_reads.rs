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
