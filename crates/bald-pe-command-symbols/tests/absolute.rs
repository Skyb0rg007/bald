use bald_pe_command_symbols::absolute::{numeric_assignments, wide_values};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};
fn assignments(values: Vec<(&str, Expr)>) -> Sections {
    Sections::from_parsed(
        values
            .into_iter()
            .map(|(name, expr)| {
                Command::Assign(Assign {
                    wrapped_name: None,
                    id: AssignId::from_u32(0),
                    name: name.into(),
                    expr,
                    overlay_boundary: false,
                    provide: false,
                    hidden: false,
                })
            })
            .collect(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}
#[test]
fn numeric_reassignments_keep_last_full_value_and_fold_negative_literals() {
    let sections = assignments(vec![
        ("target", Expr::Num(1 << 40)),
        ("other", Expr::Neg(Box::new(Expr::Num(1)))),
        ("target", Expr::Num((1 << 40) + 7)),
    ]);
    assert_eq!(
        numeric_assignments(&sections).unwrap(),
        [("target".into(), (1 << 40) + 7), ("other".into(), u64::MAX)]
    );
    assert!(
        numeric_assignments(&assignments(vec![("target", Expr::Sym("input".into()))])).is_none()
    );
}
#[test]
fn ordinary_values_need_no_parallel_value_allocation() {
    assert!(wide_values(&[("low".into(), u32::MAX as u64)]).is_empty());
    assert_eq!(
        wide_values(&[("low".into(), 7), ("high".into(), u64::MAX)]),
        [7, u64::MAX]
    );
}
