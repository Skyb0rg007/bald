use bald_script_early::{
    DefaultPhase, Defined, FactKind, default_provided, input_provided, name_provided,
};
use bald_script_expr::AssignId;

#[test]
fn provide_queries_ignore_other_fact_kinds_and_preserve_values() {
    let fact = |kind, id, name: &[u8], value| Defined {
        kind,
        assignment: Some(AssignId::from_u32(id)),
        boundary: 0,
        name: name.to_vec(),
        value,
    };
    let mut facts = vec![
        fact(FactKind::Reference, 7, b"p", true),
        fact(FactKind::Defined, 12, b"q", true),
        fact(FactKind::Provide, 11, b"p", false),
        fact(FactKind::Provide, 11, b"p", true),
        fact(FactKind::Provide, 12, b"q", false),
        fact(
            FactKind::Default {
                command: 1,
                phase: DefaultPhase::After,
            },
            7,
            b"p",
            true,
        ),
        fact(
            FactKind::Default {
                command: 2,
                phase: DefaultPhase::After,
            },
            8,
            b"r",
            false,
        ),
        fact(
            FactKind::Default {
                command: 3,
                phase: DefaultPhase::Before,
            },
            9,
            b"s",
            true,
        ),
    ];
    facts.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.assignment.cmp(&b.assignment))
            .then_with(|| a.name.cmp(&b.name))
    });
    for (id, expected) in [(7, false), (11, true), (12, false), (100, false)] {
        assert_eq!(
            input_provided(Some(&facts), AssignId::from_u32(id)),
            expected
        );
    }
    for (id, expected) in [(7, true), (8, false), (9, false), (11, false)] {
        assert_eq!(
            default_provided(Some(&facts), AssignId::from_u32(id)),
            expected
        );
    }
    assert!(name_provided(Some(&facts), b"p"));
    assert!(!name_provided(Some(&facts), b"q"));
    assert!(!input_provided(None, AssignId::from_u32(11)));
}
