use bald_input_script::ImplicitScript;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, OutputSection, SecCommand, Sections};

fn assignment(i: usize, expr: Expr) -> Assign {
    Assign {
        wrapped_name: None,
        id: AssignId::from_u32(i as u32),
        name: format!("unchanged{i}").into(),
        expr,
        overlay_boundary: false,
        provide: i.is_multiple_of(2),
        hidden: i.is_multiple_of(3),
    }
}

/// Each expression as an assignment, an assertion and every expression
/// field of an output section.
fn script(expressions: &[Expr]) -> (Vec<Assign>, Sections) {
    let mut sections = Sections::default();
    let assigns: Vec<_> = expressions.iter().cloned().enumerate().map(|(i, e)| assignment(i, e)).collect();
    for a in &assigns {
        sections.edit_commands(|commands| {
            commands.push(Command::Assign(a.clone()));
            commands.push(Command::Assert(a.expr.clone(), "unchanged message".into()));
            commands.push(Command::Output(Box::new(OutputSection {
                name: "unchanged-section".into(),
                addr: Some(a.expr.clone()),
                align: Some(a.expr.clone()),
                subalign: Some(a.expr.clone()),
                at: Some(a.expr.clone()),
                body: vec![SecCommand::Assign(a.clone())],
                ..Default::default()
            })))
        });
    }
    (assigns, sections)
}

/// Under `--wrap=foo --wrap=bar`, every read in `before` is renamed as in
/// `after`, while assigned names, messages and section names keep their
/// spelling, in explicit and implicit scripts alike.
fn check(before: Vec<Expr>, after: Vec<Expr>) {
    let wrap = ["foo".to_owned(), "bar".to_owned()];
    let (assigns, sections) = script(&before);
    let (expected_assigns, expected) = script(&after);
    for wrap in [&[][..], &wrap] {
        let (want_assigns, want) = if wrap.is_empty() { (&assigns, &sections) } else { (&expected_assigns, &expected) };
        let mut renamed = sections.clone();
        bald_script_wrap::rename_references(Some(&mut renamed), &mut [], wrap);
        assert_eq!(format!("{renamed:?}"), format!("{want:?}"));
        let mut implicit =
            ImplicitScript { assignments: assigns.clone(), sections: Some(sections.clone()), ..Default::default() };
        bald_script_wrap::rename_implicit(&mut implicit, wrap);
        assert_eq!(
            format!("{:?}", (&implicit.assignments, &implicit.sections)),
            format!("{:?}", (want_assigns, Some(want)))
        );
    }
}

fn parse(text: &str) -> Expr {
    bald_script::parse_expression(text).unwrap()
}

#[test]
fn every_expression_family_renames_its_reads() {
    let (before, after): (Vec<_>, Vec<_>) = [
        ("foo", "__wrap_foo"),
        ("DEFINED(foo)", "DEFINED(__wrap_foo)"),
        ("-foo", "-__wrap_foo"),
        ("~foo", "~__wrap_foo"),
        ("!foo", "!__wrap_foo"),
        ("ABSOLUTE(foo)", "ABSOLUTE(__wrap_foo)"),
        ("LOG2CEIL(foo)", "LOG2CEIL(__wrap_foo)"),
        ("SEGMENT_START(\"text\",foo)", "SEGMENT_START(\"text\",__wrap_foo)"),
        ("ASSERT(foo,\"check\")", "ASSERT(__wrap_foo,\"check\")"),
        ("DATA_SEGMENT_END(foo)", "DATA_SEGMENT_END(__wrap_foo)"),
        ("foo+bar+__real_foo", "__wrap_foo+__wrap_bar+foo"),
        ("MAX(foo,bar)", "MAX(__wrap_foo,__wrap_bar)"),
        ("MIN(foo,__real_bar)", "MIN(__wrap_foo,bar)"),
        ("DATA_SEGMENT_ALIGN(foo,bar)", "DATA_SEGMENT_ALIGN(__wrap_foo,__wrap_bar)"),
        ("DATA_SEGMENT_RELRO_END(foo,bar)", "DATA_SEGMENT_RELRO_END(__wrap_foo,__wrap_bar)"),
        ("foo?bar:__real_foo", "__wrap_foo?__wrap_bar:foo"),
        ("ALIGN(foo)", "ALIGN(__wrap_foo)"),
        ("ALIGN(foo,bar)", "ALIGN(__wrap_foo,__wrap_bar)"),
        ("other+__real_other+__wrap_foo", "other+__real_other+__wrap_foo"),
        ("42", "42"),
        (".", "."),
        ("ADDR(.text)", "ADDR(.text)"),
        ("LOADADDR(.text)", "LOADADDR(.text)"),
        ("ORIGIN(region)", "ORIGIN(region)"),
        ("LENGTH(region)", "LENGTH(region)"),
        ("SIZEOF(.text)", "SIZEOF(.text)"),
        ("ALIGNOF(.text)", "ALIGNOF(.text)"),
        ("SIZEOF_HEADERS", "SIZEOF_HEADERS"),
        ("CONSTANT(MAXPAGESIZE)", "CONSTANT(MAXPAGESIZE)"),
    ]
    .into_iter()
    .map(|(before, after)| (parse(before), parse(after)))
    .unzip();
    check(before, after);
    check(vec![], vec![]);
}

#[test]
fn nested_trees_and_long_unary_chains_rename_every_leaf() {
    let mut seed = 919u64;
    let (mut before, mut after) = (Vec::new(), Vec::new());
    let sym = |name: &str| Expr::Sym(name.into());
    for _ in 0..128 {
        let (mut old, mut new) = (sym("foo"), sym("__wrap_foo"));
        for _ in 0..16 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let build = |inner: Expr, wrapped: bool| match seed >> 62 {
                0 => Expr::Neg(Box::new(inner)),
                1 => Expr::Max(Box::new(sym(if wrapped { "__wrap_bar" } else { "bar" })), Box::new(inner)),
                2 => Expr::Cond(
                    Box::new(Expr::Defined(if wrapped { "__wrap_foo" } else { "foo" }.into())),
                    Box::new(inner),
                    Box::new(sym(if wrapped { "foo" } else { "__real_foo" })),
                ),
                _ => Expr::Align(Some(Box::new(inner)), Box::new(Expr::Num(16))),
            };
            (old, new) = (build(old, false), build(new, true));
        }
        before.push(old);
        after.push(new);
    }
    let chain = |leaf| (0..512).fold(sym(leaf), |a, _| Expr::Neg(Box::new(a)));
    before.push(chain("foo"));
    after.push(chain("__wrap_foo"));
    check(before, after);
}

#[test]
fn defsym_aliases_rename_their_targets_only() {
    let mut aliases =
        vec![("foo".into(), "foo".into()), ("bar".into(), "__real_foo".into()), ("baz".into(), "other".into())];
    bald_script_wrap::rename_references(None, &mut aliases, &["foo".into()]);
    let expected: Vec<(String, String)> =
        vec![("foo".into(), "__wrap_foo".into()), ("bar".into(), "foo".into()), ("baz".into(), "other".into())];
    assert_eq!(aliases, expected);
}
