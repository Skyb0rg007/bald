use bald_script_early::{Defined, FactKind, input_provided, name_provided, with_dso_definitions};
use bald_script_expr::AssignId;

#[test]
fn dso_definition_completion_does_not_activate_a_provide_observation() {
    let assignment = AssignId::from_u32(7);
    let facts = vec![
        Defined {
            kind: FactKind::Defined,
            boundary: 4,
            assignment: Some(assignment),
            name: b"chosen".to_vec(),
            value: false,
        },
        Defined {
            kind: FactKind::Provide,
            boundary: 4,
            assignment: Some(assignment),
            name: b"chosen".to_vec(),
            value: false,
        },
    ];
    let completed = with_dso_definitions(Some(&facts), &[(b"chosen".to_vec(), 1)]).unwrap();
    assert!(completed[0].value);
    assert!(!completed[1].value);
    assert!(!input_provided(Some(&completed), assignment));
    assert!(!name_provided(Some(&completed), b"chosen"));
    let mut activated = completed;
    activated[1].value = true;
    assert!(input_provided(Some(&activated), assignment));
    assert!(name_provided(Some(&activated), b"chosen"));
    assert!(!input_provided(Some(&activated), AssignId::from_u32(8)));
    assert!(!name_provided(Some(&activated), b"other"));
    activated[0].value = false;
    assert!(
        with_dso_definitions(Some(&activated), &[(b"chosen".to_vec(), 1)]).is_none(),
        "an activated self-default retains its earlier false DEFINED observation"
    );
}

#[test]
fn source_command_indices_do_not_alias_assignment_identities() {
    use bald_script_early::{DefaultPhase, default_provided};
    let assignment = AssignId::from_u32(0);
    let mut facts = vec![Defined {
        kind: FactKind::Default { command: 0, phase: DefaultPhase::After },
        assignment: None,
        boundary: 0,
        name: b"_end".to_vec(),
        value: true,
    }];
    assert!(!default_provided(Some(&facts), assignment));
    assert!(!input_provided(Some(&facts), assignment));
    facts.push(Defined {
        kind: FactKind::Default { command: 2, phase: DefaultPhase::After },
        assignment: Some(assignment),
        boundary: 1,
        name: b"_end".to_vec(),
        value: true,
    });
    assert!(default_provided(Some(&facts), assignment));
    assert!(!input_provided(Some(&facts), assignment));
    facts[1].kind = FactKind::Default { command: 2, phase: DefaultPhase::Before };
    assert!(!default_provided(Some(&facts), assignment));
}
