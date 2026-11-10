use bald_elf_provide_facts::positional::{arithmetic_ready, guarded_arithmetic_reads};
use bald_script_expr::Expr;

fn default(name: &str, fallback: Expr) -> Expr {
    Expr::Cond(Box::new(Expr::Defined(name.into())), Box::new(Expr::Sym(name.into())), Box::new(fallback))
}

#[test]
fn undefined_untaken_fallback_does_not_block_positional_readiness() {
    let expression = default("primary", Expr::Sym("fallback".into()));
    let reads = guarded_arithmetic_reads(&expression).unwrap();
    assert!(arithmetic_ready(&reads, &|name| name == b"primary"));
    assert!(arithmetic_ready(&reads, &|name| name == b"fallback"));
    assert!(!arithmetic_ready(&reads, &|_| false));
    let mut guard_names = Vec::new();
    for (_, guard) in &reads {
        guard.as_ref().unwrap().symbol_refs(&mut guard_names);
    }
    assert_eq!(guard_names, [b"primary".as_slice()]);
}

#[test]
fn nested_defined_guards_evaluate_only_the_selected_operand() {
    let expression = default("first", default("second", Expr::Sym("missing".into())));
    let reads = guarded_arithmetic_reads(&expression).unwrap();
    assert!(arithmetic_ready(&reads, &|name| name == b"first"));
    assert!(arithmetic_ready(&reads, &|name| name == b"second"));
    assert!(!arithmetic_ready(&reads, &|_| false));
}

#[test]
fn constants_short_circuit_but_address_dependent_tests_stay_conservative() {
    for test in [Expr::Num(0), Expr::Sym("condition".into())] {
        let expression =
            Expr::Cond(Box::new(test.clone()), Box::new(Expr::Sym("missing".into())), Box::new(Expr::Num(7)));
        let reads = guarded_arithmetic_reads(&expression).unwrap();
        assert_eq!(arithmetic_ready(&reads, &|name| name == b"condition"), matches!(test, Expr::Num(0)));
    }
    assert!(guarded_arithmetic_reads(&Expr::Dot).is_none());
}

#[test]
fn predicate_presence_is_distinct_from_its_selected_operands_readiness() {
    use bald_elf_provide_facts::positional::arithmetic_ready_with;
    let expression = Expr::Cond(
        Box::new(Expr::Defined("trigger".into())),
        Box::new(Expr::Sym("late".into())),
        Box::new(Expr::Num(7)),
    );
    let reads = guarded_arithmetic_reads(&expression).unwrap();
    // A kept DSO or earlier script can define trigger while late is still
    // unavailable. Unknown DSO retention must also keep this branch pending.
    for known in [Some(true), None] {
        assert!(!arithmetic_ready_with(&reads, &|_| false, &|_| known));
    }
    assert!(arithmetic_ready_with(&reads, &|_| false, &|_| Some(false)));
    assert!(arithmetic_ready_with(&reads, &|name| name == b"late", &|_| None));
}
