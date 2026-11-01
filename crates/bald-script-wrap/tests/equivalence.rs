mod reference;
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
fn check(expressions: Vec<Expr>) {
    let mut original = Sections::default();
    let assigns: Vec<_> = expressions
        .into_iter()
        .enumerate()
        .map(|(i, e)| assignment(i, e))
        .collect();
    for a in &assigns {
        original.edit_commands(|commands| commands.push(Command::Assign(a.clone())));
        original.edit_commands(|commands| {
            commands.push(Command::Assert(a.expr.clone(), "unchanged message".into()))
        });
        original.edit_commands(|commands| {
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
    for wrap in [
        vec![],
        vec!["foo".to_owned()],
        vec![
            "foo".into(),
            "bar".into(),
            "__wrap_foo".into(),
            "__real_foo".into(),
        ],
    ] {
        let mut a = original.clone();
        let mut b = original.clone();
        let mut aa = vec![
            ("foo".into(), "foo".into()),
            ("bar".into(), "__real_foo".into()),
            ("baz".into(), "other".into()),
        ];
        let mut bb = aa.clone();
        bald_script_wrap::rename_references(Some(&mut a), &mut aa, &wrap);
        reference::rename_references(Some(&mut b), &mut bb, &wrap);
        assert_eq!(aa, bb);
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        bald_script_wrap::rename_references(None, &mut aa, &wrap);
        reference::rename_references(None, &mut bb, &wrap);
        assert_eq!(aa, bb);
        let mut a = ImplicitScript {
            assignments: assigns.clone(),
            sections: Some(original.clone()),
            ..Default::default()
        };
        let mut b = ImplicitScript {
            assignments: assigns.clone(),
            sections: Some(original.clone()),
            ..Default::default()
        };
        bald_script_wrap::rename_implicit(&mut a, &wrap);
        reference::rename_implicit(&mut b, &wrap);
        assert_eq!(
            format!("{:?}", (&a.assignments, &a.sections)),
            format!("{:?}", (&b.assignments, &b.sections))
        );
    }
}
#[test]
fn every_expression_family_matches_original() {
    let expressions = [
        "foo",
        "DEFINED(foo)",
        "-foo",
        "~foo",
        "!foo",
        "ABSOLUTE(foo)",
        "LOG2CEIL(foo)",
        "SEGMENT_START(\"text\",foo)",
        "ASSERT(foo,\"check\")",
        "DATA_SEGMENT_END(foo)",
        "foo+bar+__real_foo",
        "MAX(foo,bar)",
        "MIN(foo,bar)",
        "DATA_SEGMENT_ALIGN(foo,bar)",
        "DATA_SEGMENT_RELRO_END(foo,bar)",
        "foo?bar:__real_foo",
        "ALIGN(foo)",
        "ALIGN(foo,bar)",
        "42",
        ".",
        "ADDR(.text)",
        "LOADADDR(.text)",
        "ORIGIN(region)",
        "LENGTH(region)",
        "SIZEOF(.text)",
        "ALIGNOF(.text)",
        "SIZEOF_HEADERS",
        "CONSTANT(MAXPAGESIZE)",
    ]
    .into_iter()
    .map(|text| bald_script::parse_expression(text).unwrap())
    .collect();
    check(expressions);
    check(vec![]);
}
#[test]
fn nested_trees_and_long_sibling_runs_match_original() {
    let mut seed = 919u64;
    let mut roots = Vec::new();
    for _ in 0..128 {
        let mut expr = Expr::Sym("foo".into());
        for _ in 0..16 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            expr = match seed >> 62 {
                0 => Expr::Neg(Box::new(expr)),
                1 => Expr::Max(Box::new(Expr::Sym("bar".into())), Box::new(expr)),
                2 => Expr::Cond(
                    Box::new(Expr::Defined("foo".into())),
                    Box::new(expr),
                    Box::new(Expr::Sym("__real_foo".into())),
                ),
                _ => Expr::Align(Some(Box::new(expr)), Box::new(Expr::Num(16))),
            };
        }
        roots.push(expr);
    }
    roots.push((0..512).fold(Expr::Sym("foo".into()), |a, _| Expr::Neg(Box::new(a))));
    check(roots);
}
