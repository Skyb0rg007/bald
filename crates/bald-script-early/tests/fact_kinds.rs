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
}
