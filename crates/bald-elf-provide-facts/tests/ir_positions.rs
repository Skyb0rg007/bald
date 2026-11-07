use bald_elf_provide_facts::positional::ir_references;
use bald_input_script::{PositionalProvide, ProvidePhase};
use bald_script_expr::AssignId;

#[test]
fn original_ir_mentions_observe_each_provider_boundary_before_codegen_remaps_it() {
    let providers: Vec<_> = [1, 3, 5]
        .into_iter()
        .enumerate()
        .map(|(id, position)| PositionalProvide {
            name: b"hook".to_vec(),
            position,
            assignment: AssignId::from_u32(id as u32),
            phase: ProvidePhase::BeforeDefault,
        })
        .collect();
    {
        let facts = vec![(b"unrelated".to_vec(), 0, false), (b"hook".to_vec(), 1, true)];
        let active = ir_references(&providers, &facts);
        assert!(!active.contains(&AssignId::from_u32(0)), "same-boundary reads are not earlier");
        assert!(active.contains(&AssignId::from_u32(1)));
        assert!(active.contains(&AssignId::from_u32(2)));
        let mut defined = facts;
        defined.push((b"hook".to_vec(), 3, false));
        let active = ir_references(&providers, &defined);
        assert!(active.contains(&AssignId::from_u32(1)), "later definitions cannot undo an opening");
        assert!(!active.contains(&AssignId::from_u32(2)), "an earlier IR definition blocks PROVIDE");
    }
}

#[test]
fn only_layout_independent_arithmetic_can_prove_rhs_available_at_opening() {
    use bald_elf_provide_facts::positional::arithmetic_reads;
    use bald_script_expr::Expr;
    assert_eq!(arithmetic_reads(&Expr::Num(0)), Some(vec![]));
    let alias = Expr::Sym("target".into());
    assert_eq!(arithmetic_reads(&alias), Some(vec![b"target".as_slice()]));
    let arithmetic = Expr::Max(Box::new(alias), Box::new(Expr::Num(1)));
    assert_eq!(arithmetic_reads(&arithmetic), Some(vec![b"target".as_slice()]));
    for expression in
        [Expr::Dot, Expr::Addr(".text".into()), Expr::SizeOf(".text".into()), Expr::Defined("target".into())]
    {
        assert_eq!(arithmetic_reads(&expression), None);
    }
}
