use bald_archive_extract::IdState;
use bald_archive_providers::Symbols;
use bald_pe_extract_scan::{events::Reads, walk};

fn selected(mut reads: Reads) -> Vec<u64> {
    reads.definitions.sort_unstable_by(|a, b| b.cmp(a));
    reads.references.sort_by_key(|reference| std::cmp::Reverse(reference.0));
    let mut selected = Vec::new();
    let (_, state) = walk::extend(
        IdState::new(3).unwrap(),
        reads,
        |id| match id {
            1 => Some((1, 30)),
            2 => Some((1, 20)),
            _ => None,
        },
        |(_, offset), _, frontier| {
            assert_eq!(frontier.event(), 1);
            selected.push(offset);
            Ok(if offset == 30 {
                assert!(!frontier.is_defined(2), "a later object has not been read yet");
                Symbols { defined: vec![1], undefined: vec![2] }
            } else {
                Symbols { defined: vec![2], undefined: vec![] }
            })
        },
        |member, _| member.0 as u64,
    )
    .unwrap();
    assert!(state.is_defined(2));
    selected
}

#[test]
fn archive_dependencies_load_before_a_future_object_definition() {
    assert_eq!(selected(Reads { definitions: vec![(2, 2)], references: vec![(0, 1, false)] }), [30, 20]);
}

#[test]
fn future_object_references_do_not_previsit_an_archive_dependency() {
    assert_eq!(selected(Reads { definitions: vec![], references: vec![(0, 1, false), (2, 2, false)] }), [30, 20]);
}

#[test]
fn later_input_root_batches_merge_with_earlier_pending_members() {
    let mut selected = Vec::new();
    walk::extend(
        IdState::new(3).unwrap(),
        Reads { definitions: vec![], references: vec![(1, 2, false), (0, 1, false)] },
        |id| Some((3, if id == 1 { 30 } else { 20 })),
        |(_, offset), &id, frontier| {
            assert_eq!(frontier.event(), 3);
            selected.push(offset);
            Ok(Symbols { defined: vec![id], undefined: vec![] })
        },
        |member, _| member.0 as u64,
    )
    .unwrap();
    assert_eq!(selected, [20, 30]);
}

#[test]
fn all_current_definitions_precede_references_without_reading_a_future_definition() {
    let mut selected = Vec::new();
    walk::extend(
        IdState::new(4).unwrap(),
        Reads { definitions: vec![(5, 3), (1, 2), (1, 1)], references: vec![(1, 3, false)] },
        |_| Some((2, 10)),
        |member, _, frontier| {
            assert!(frontier.is_defined(1) && frontier.is_defined(2));
            assert!(!frontier.is_defined(3));
            selected.push(member);
            Ok(Symbols { defined: vec![3], undefined: vec![] })
        },
        |member, _| member.0 as u64,
    )
    .unwrap();
    assert_eq!(selected, [(2, 10)]);
}
