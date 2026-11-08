use bald_script_expr::Expr;
use bald_script_operators::BinOp;

#[test]
fn nested_defined_predicates_select_only_the_evaluated_value_reads() {
    let expr = Expr::Cond(
        Box::new(Expr::Defined("a".into())),
        Box::new(Expr::Cond(
            Box::new(Expr::Bin(BinOp::Eq, Box::new(Expr::Defined("b".into())), Box::new(Expr::Num(0)))),
            Box::new(Expr::Sym("without_b".into())),
            Box::new(Expr::Sym("with_b".into())),
        )),
        Box::new(Expr::Sym("without_a".into())),
    );
    let mut reads = Vec::new();
    expr.conditional_refs(None, &mut reads);
    for (a, b, expected) in [
        (false, false, b"without_a".as_slice()),
        (false, true, b"without_a"),
        (true, false, b"without_b"),
        (true, true, b"with_b"),
    ] {
        let actual: Vec<_> = reads
            .iter()
            .filter(|(_, guard)| {
                guard.as_ref().unwrap().predicate_value(&|name| (name == b"a" && a) || (name == b"b" && b))
            })
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(actual, [expected]);
    }
}

#[test]
fn address_dependent_conditions_remain_conservative() {
    let expr = Expr::Cond(
        Box::new(Expr::Sym("choice".into())),
        Box::new(Expr::Sym("yes".into())),
        Box::new(Expr::Sym("no".into())),
    );
    let mut reads = Vec::new();
    expr.conditional_refs(None, &mut reads);
    assert_eq!(reads.iter().map(|(name, _)| *name).collect::<Vec<_>>(), [b"choice".as_slice(), b"yes", b"no"]);
    assert!(reads.iter().all(|(_, guard)| guard.is_none()));
}
