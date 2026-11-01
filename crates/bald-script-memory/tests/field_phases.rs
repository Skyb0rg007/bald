use bald_script_decls::MemoryRegion;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_operators::BinOp;
use bald_script_sections::{Command, Sections};

fn align() -> Expr {
    Expr::Align(None, Box::new(Expr::Num(4096)))
}
fn region(name: &[u8], origin: Expr, length: Expr) -> MemoryRegion {
    MemoryRegion {
        name: name.into(),
        origin,
        length,
        attributes: None,
        command_index: 10,
    }
}
fn script(regions: Vec<MemoryRegion>, commands: Vec<Command>) -> Sections {
    Sections::from_parsed(commands, vec![], vec![], regions, vec![], vec![])
}
fn assignment(name: &str, expression: Expr, id: u32) -> Command {
    Command::Assign(Assign {
        wrapped_name: None,
        id: AssignId::from_u32(id),
        name: name.into(),
        expr: expression,
        overlay_boundary: false,
        provide: false,
        hidden: false,
    })
}
#[test]
fn gnu_implicit_alignment_defaults_are_canonical_and_warn_once_per_field() {
    let sections = script(
        vec![
            region(b"A", Expr::Num(8), align()),
            region(b"B", Expr::Origin("A".into()), Expr::Length("A".into())),
        ],
        vec![],
    );
    for _ in 0..8 {
        assert_eq!(
            bald_script_memory::evaluate(&sections, 4096, &|_| None).unwrap(),
            vec![(8, u64::MAX), (8, u64::MAX)]
        );
    }
    assert_eq!(
        sections.lazy_warnings.take(),
        ["invalid length for memory region A"]
    );
    let dot = script(vec![region(b"R", Expr::Dot, Expr::Dot)], vec![]);
    assert_eq!(
        bald_script_memory::evaluate(&dot, 4096, &|_| None).unwrap(),
        vec![(0, 0)]
    );
    assert!(dot.lazy_warnings.take().is_empty());
}
#[test]
fn ternaries_stay_lazy_but_gnu_boolean_operands_are_eager() {
    let lazy = script(
        vec![region(
            b"R",
            Expr::Cond(
                Box::new(Expr::Num(1)),
                Box::new(Expr::Num(8)),
                Box::new(align()),
            ),
            Expr::Cond(
                Box::new(Expr::Num(0)),
                Box::new(align()),
                Box::new(Expr::Num(256)),
            ),
        )],
        vec![],
    );
    assert_eq!(
        bald_script_memory::evaluate(&lazy, 4096, &|_| None).unwrap(),
        vec![(8, 256)]
    );
    assert!(lazy.lazy_warnings.take().is_empty());
    let eager = script(
        vec![region(
            b"R",
            Expr::Bin(BinOp::AndAnd, Box::new(Expr::Num(0)), Box::new(align())),
            Expr::Chain(Box::new(Expr::Num(1)), vec![(BinOp::OrOr, align())]),
        )],
        vec![],
    );
    assert_eq!(
        bald_script_memory::evaluate(&eager, 4096, &|_| None).unwrap(),
        vec![(0, u64::MAX)]
    );
    assert_eq!(eager.lazy_warnings.take().len(), 2);
}
#[test]
fn cached_symbol_alignment_propagates_only_value_reads_not_defined_presence() {
    let commands = vec![
        assignment("base", align(), 0),
        assignment("alias", Expr::Sym("base".into()), 1),
    ];
    let values = script(
        vec![region(
            b"R",
            Expr::Sym("base".into()),
            Expr::Sym("alias".into()),
        )],
        commands.clone(),
    );
    assert_eq!(
        bald_script_memory::evaluate(&values, 4096, &|_| None).unwrap(),
        vec![(0, u64::MAX)]
    );
    assert_eq!(values.lazy_warnings.take().len(), 2);
    let defined = script(
        vec![region(
            b"R",
            Expr::Defined("base".into()),
            Expr::Defined("alias".into()),
        )],
        commands,
    );
    assert_eq!(
        bald_script_memory::evaluate(&defined, 4096, &|_| None).unwrap(),
        vec![(1, 1)]
    );
    assert!(defined.lazy_warnings.take().is_empty());
}
#[test]
fn missing_and_invalid_field_diagnostics_deduplicate_by_raw_identity_and_kind() {
    let sections = script(
        vec![region(
            b"R",
            Expr::Origin("missing".into()),
            Expr::Length("missing".into()),
        )],
        vec![],
    );
    for _ in 0..8 {
        assert_eq!(
            bald_script_memory::evaluate(&sections, 4096, &|_| None).unwrap(),
            vec![(0, u64::MAX)]
        );
    }
    let cloned = sections.clone();
    bald_script_memory::evaluate(&cloned, 4096, &|_| None).unwrap();
    assert_eq!(cloned.lazy_warnings.take().len(), 1);
    assert_eq!(
        sections.lazy_warnings.take(),
        ["memory region `missing` not declared"]
    );
    bald_script_memory::evaluate(&sections, 4096, &|_| None).unwrap();
    assert_eq!(sections.lazy_warnings.take().len(), 1);
    let raw = script(
        vec![
            region(b"\xff", align(), Expr::Num(1)),
            region(b"\xfe", align(), Expr::Num(1)),
        ],
        vec![],
    );
    bald_script_memory::evaluate(&raw, 4096, &|_| None).unwrap();
    assert_eq!(raw.lazy_warnings.take().len(), 2);
    let mut lld = script(vec![region(b"R", align(), Expr::Num(64))], vec![]);
    lld.lld = true;
    assert_eq!(
        bald_script_memory::evaluate(&lld, 4096, &|_| None).unwrap(),
        vec![(0, 64)]
    );
    assert!(lld.lazy_warnings.take().is_empty());
}

#[test]
fn lld_fields_reject_selected_dot_but_implicit_align_and_prefix_dot_symbols_are_zero() {
    let mut direct = script(vec![region(b"R", Expr::Dot, Expr::Num(1))], vec![]);
    direct.lld = true;
    assert!(
        bald_script_memory::evaluate(&direct, 4096, &|_| None)
            .unwrap_err()
            .to_string()
            .contains("location counter")
    );
    let mut lazy = script(
        vec![region(
            b"R",
            Expr::Cond(
                Box::new(Expr::Num(1)),
                Box::new(align()),
                Box::new(Expr::Dot),
            ),
            Expr::Num(1),
        )],
        vec![],
    );
    lazy.lld = true;
    assert_eq!(
        bald_script_memory::evaluate(&lazy, 4096, &|_| None).unwrap(),
        vec![(0, 1)]
    );
    let mut prefix = script(
        vec![region(
            b"R",
            Expr::Sym("base".into()),
            Expr::Sym("alias".into()),
        )],
        vec![
            assignment("base", Expr::Dot, 0),
            assignment("alias", Expr::Sym("base".into()), 1),
        ],
    );
    prefix.lld = true;
    assert_eq!(
        bald_script_memory::evaluate(&prefix, 4096, &|_| None).unwrap(),
        vec![(0, 0)]
    );
    assert!(prefix.lazy_warnings.take().is_empty());
}

#[test]
fn lld_explicit_field_cursor_preserves_early_and_late_phases() {
    let length = Expr::Bin(
        BinOp::Add,
        Box::new(Expr::Align(None, Box::new(Expr::Num(16)))),
        Box::new(Expr::Num(64)),
    );
    let mut sections = script(vec![region(b"R", align(), length)], vec![]);
    sections.lld = true;
    for (cursor, expected) in [
        (0, (0, 64)),
        (0x401030, (0x402000, 0x401070)),
        (0x509123, (0x50a000, 0x509170)),
        (0x403002, (0x404000, 0x403050)),
    ] {
        assert_eq!(
            bald_script_memory::evaluate_defined_at(&sections, 4096, cursor, &|_| None, &|_| false)
                .unwrap(),
            vec![expected]
        );
    }
    let mut prefix = script(
        vec![region(
            b"R",
            Expr::Sym("base".into()),
            Expr::Sym("alias".into()),
        )],
        vec![
            assignment("base", Expr::Dot, 0),
            assignment("alias", Expr::Sym("base".into()), 1),
        ],
    );
    prefix.lld = true;
    assert_eq!(
        bald_script_memory::evaluate_defined_at(&prefix, 4096, 0x509123, &|_| None, &|_| false)
            .unwrap(),
        vec![(0, 0)]
    );
    assert_eq!(
        bald_script_memory::evaluate_defined_at(
            &prefix,
            4096,
            0x509123,
            &|name| (name == b"base").then_some(4096),
            &|_| true
        )
        .unwrap(),
        vec![(4096, 4096)]
    );
}

#[test]
fn literal_field_query_does_not_evaluate_other_dynamic_fields() {
    let mut sections = Sections::from_parsed(
        vec![],
        vec![],
        vec![],
        vec![region(b"R", Expr::Num(8), Expr::Sym("unavailable".into()))],
        vec![("alias".into(), "R".into())],
        vec![],
    );
    sections.lld = true;
    assert_eq!(
        bald_script_memory::field_at(
            &sections,
            4096,
            0x509123,
            b"alias",
            true,
            &|_| panic!("literal field must not evaluate a symbol"),
            &|_| false
        )
        .unwrap(),
        Some(8)
    );
    assert_eq!(
        bald_script_memory::field_at(
            &sections,
            4096,
            0x509123,
            b"absent",
            true,
            &|_| panic!("absent field must not evaluate a symbol"),
            &|_| false
        )
        .unwrap(),
        None
    );
}

#[test]
fn headers_are_observed_only_in_selected_memory_operands() {
    for gate in [false, true] {
        let expression = Expr::Cond(Box::new(Expr::Defined("headers".into())), Box::new(Expr::SizeOfHeaders), Box::new(Expr::Num(4096)));
        let sections = script(vec![region(b"RAM", expression, Expr::Num(8192))], vec![]);
        let used = std::cell::Cell::new(false);
        let values = bald_script_memory::evaluate_defined_observed(&sections, 4096, &|_| None, &|_| gate, &used).unwrap();
        assert_eq!(used.get(), gate);
        assert_eq!(values, vec![(if gate { 0 } else { 4096 }, 8192)]);
    }
}
