use bald_lto_rescan::groups::preserve_read_order;
use bald_resolve_extract_types::Selection;

#[test]
fn eager_replay_keeps_the_claimant_before_its_archive_dependency() {
    let mut previous = Selection::eager(vec![true, true, true, false]);
    previous.order = vec![2, 1];
    previous.load_order = Some(vec![1, 3, 2, 0]);
    let mut next = Selection::eager(vec![true; 4]);
    next.order = vec![3];
    next.load_order = Some(vec![1, 2, 3, 4]);

    preserve_read_order(&mut previous, &mut next);

    assert_eq!(next.load_order, Some(vec![1, 3, 2, 4]));
    assert!(previous.load_order.is_none());
}

#[test]
fn replay_does_not_replace_sparse_extraction_order_with_physical_eager_ranks() {
    let mut previous = Selection::eager(vec![true; 3]);
    previous.order = vec![2, 1];
    let mut next = Selection::eager(vec![true; 3]);
    next.load_order = Some(vec![1, 2, 3]);

    preserve_read_order(&mut previous, &mut next);

    assert!(next.load_order.is_none());
    assert_eq!(previous.order, [2, 1]);
}
