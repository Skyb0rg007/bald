use bald_resolve_load_order::{Arrival, complete, gnu_order};
use bald_resolve_scan_order::Visit;

#[test]
fn lld_regular_definitions_precede_recursive_extractions_at_the_same_input() {
    let mut arrival = Arrival::new(vec![true, false, false, true, true]);
    arrival.advance(0);
    arrival.advance(3);
    arrival.member(2);
    arrival.member(1);
    let order = arrival.finish();
    assert_eq!(order, [0, 3, 2, 1, 4]);
    assert!(complete(&[true; 5], &order));
}

#[test]
fn gnu_rescans_follow_regular_first_pass_and_preserve_member_sequence() {
    let visit = |rank: u32, pass: u32, archive: u32| {
        Visit::from_sweep_key(
            (u128::from(rank) << 96) | (u128::from(pass) << 64) | (u128::from(archive) << 32),
        )
        .0
    };
    let visits = [
        visit(2, 0, 0),
        visit(4, 1, 1),
        visit(4, 1, 1),
        visit(4, 0, 3),
        visit(6, 0, 4),
    ];
    let order = gnu_order(&[true; 5], &visits, &[2, 1]);
    assert_eq!(order, [0, 3, 2, 1, 4]);
}

#[test]
fn complete_order_rejects_duplicates_missing_dead_and_out_of_range_events() {
    let live = [true, false, true, true];
    assert!(complete(&live, &[0, 3, 2]));
    for invalid in [&[0, 0, 2][..], &[0, 2], &[0, 1, 2], &[0, 2, 4]] {
        assert!(!complete(&live, invalid));
    }
}

#[test]
fn option_roots_wait_for_the_archive_read_without_reading_later_regular_inputs() {
    for _option in ["-u", "--require-defined"] {
        let mut arrival = Arrival::new(vec![true, false, true]);
        arrival.advance(1);
        arrival.member(1);
        assert_eq!(arrival.finish(), [0, 1, 2]);
    }
}
