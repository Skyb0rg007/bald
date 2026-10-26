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
