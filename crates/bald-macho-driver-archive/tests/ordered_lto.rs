use bald_archive_providers::Symbols;
use bald_macho_driver_archive::ordered::{Inputs, extract};

#[test]
fn a_later_eager_definition_does_not_suppress_an_earlier_archive_read() {
    let objects = [(vec![], vec![0]), (vec![0], vec![])];
    let members = [Some(Symbols { defined: vec![0], undefined: vec![] })];
    for order in [[0, 2, 1], [2, 0, 1]] {
        let mut loaded = Vec::new();
        extract(
            Inputs { objects: &objects, members: &members, order: &order, definers: &[0], forced: &[] },
            &[],
            |member, _| loaded.push(member),
        )
        .unwrap();
        assert_eq!(loaded, [0]);
    }
    let mut loaded = Vec::new();
    extract(
        Inputs { objects: &objects, members: &members, order: &[1, 0, 2], definers: &[0], forced: &[] },
        &[],
        |member, _| loaded.push(member),
    )
    .unwrap();
    assert!(loaded.is_empty(), "an earlier eager definition keeps the member lazy");
}

#[test]
fn forced_objc_metadata_loads_even_without_an_external_definition() {
    let members =
        [Some(Symbols { defined: vec![], undefined: vec![0] }), Some(Symbols { defined: vec![0], undefined: vec![] })];
    let mut loaded = Vec::new();
    extract(
        Inputs { objects: &[], members: &members, order: &[0, 1], definers: &[1], forced: &[true, false] },
        &[],
        |member, _| loaded.push(member),
    )
    .unwrap();
    assert_eq!(loaded, [0, 1]);
}
