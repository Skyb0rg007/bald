use bald_archive_extract::{IdState, member_order::extend};
use bald_archive_providers::Symbols;
#[test]
fn forward_references_join_the_walk_and_backward_references_wait() {
    let mut order = Vec::new();
    extend(
        IdState::new(5).unwrap(),
        [],
        [(1, false), (4, false)],
        |id| Some((0, id as u64)),
        |(_, offset), _, _| {
            order.push(offset);
            Ok(Symbols {
                defined: vec![offset as usize],
                undefined: match offset {
                    1 => vec![3],
                    3 => vec![2],
                    _ => vec![],
                },
            })
        },
        |member, _| member.0 as u64,
    )
    .unwrap();
    assert_eq!(order, [1, 3, 4, 2]);
}
#[test]
fn a_definition_from_an_earlier_member_cancels_a_pending_map_claim() {
    let mut order = Vec::new();
    extend(
        IdState::new(3).unwrap(),
        [],
        [(1, false), (2, false)],
        |id| Some((0, id as u64)),
        |(_, offset), _, _| {
            order.push(offset);
            Ok(Symbols { defined: vec![1, 2], undefined: vec![] })
        },
        |member, _| member.0 as u64,
    )
    .unwrap();
    assert_eq!(order, [1]);
}
