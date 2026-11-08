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
    assert_eq!(arithmetic_reads(&Expr::Defined("target".into())), Some(vec![]));
    assert_eq!(
        arithmetic_reads(&Expr::Cond(
            Box::new(Expr::Defined("target".into())),
            Box::new(Expr::Sym("target".into())),
            Box::new(Expr::Sym("fallback".into()))
        )),
        Some(vec![b"fallback".as_slice()])
    );
    for expression in [Expr::Dot, Expr::Addr(".text".into()), Expr::SizeOf(".text".into())] {
        assert_eq!(arithmetic_reads(&expression), None);
    }
}

#[test]
fn readiness_boundaries_follow_eager_arrivals_without_late_archive_prefixes() {
    use bald_elf_provide_facts::positional::remap_readiness;
    use bald_script_early::{Defined, FactKind};
    let fact = |boundary, kind, assignment| Defined { boundary, kind, assignment, name: b"p".to_vec(), value: true };
    let id = Some(AssignId::from_u32(0));
    let mut facts =
        vec![fact(1, FactKind::Assignment, id), fact(2, FactKind::Assignment, id), fact(3, FactKind::Assignment, id)];
    remap_readiness(&mut facts, &[1, 2, 3], [0, 1, 2].into_iter());
    assert_eq!(facts.iter().map(|f| f.boundary).collect::<Vec<_>>(), [2, 3, 4]);
    let mut facts = vec![
        fact(1, FactKind::Assignment, id),
        fact(3, FactKind::Assignment, id),
        fact(6, FactKind::Assignment, id),
        fact(1, FactKind::Reference, id),
        fact(1, FactKind::Assignment, None),
    ];
    // Slot1's archive member arrives at5, after the next eager input at2.
    remap_readiness(&mut facts, &[1, 5, 2, 0, 3, 4], [0, 2, 4, 5].into_iter());
    assert_eq!(facts.iter().map(|f| f.boundary).collect::<Vec<_>>(), [2, 3, 6, 1, 1]);
}

#[test]
fn post_plugin_scan_preserves_only_the_originally_accepted_ir_provider() {
    use bald_elf_provide_facts::positional::retain_references;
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
    let referenced = ir_references(&providers, &[(b"hook".to_vec(), 0, true)]);
    let mut definitions: Vec<_> = [1, 3, 5].into_iter().map(|at| (b"hook".to_vec(), at, true)).collect();
    retain_references(&mut definitions, &providers, &referenced, &[(b"hook".to_vec(), 3)]);
    assert_eq!(definitions.iter().map(|d| d.2).collect::<Vec<_>>(), [true, false, true]);
}
