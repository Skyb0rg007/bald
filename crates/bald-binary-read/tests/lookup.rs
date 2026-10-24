use bald_binary_read::lookup::ForwardLookup;
use std::cell::Cell;

#[test]
fn increasing_queries_visit_each_record_once_including_key_zero() {
    let rows: Vec<_> = (0..64).map(|i| (i, i + 100)).collect();
    let visits = Cell::new(0);
    let mut lookup = ForwardLookup::new(
        || rows.iter().copied(),
        |row: &(usize, usize)| {
            visits.set(visits.get() + 1);
            row.0
        },
    );
    assert_eq!(visits.get(), 0);
    for &(key, value) in &rows {
        assert_eq!(lookup.find(key), Some((key, value)));
    }
    assert_eq!(visits.get(), rows.len());
    assert_eq!(lookup.find(65), None);
    assert_eq!(visits.get(), rows.len());
}
#[test]
fn arbitrary_input_and_query_orders_keep_the_first_matching_item() {
    for rows in [
        vec![(0, 10), (1, 11), (2, 12), (3, 13)],
        vec![(3, 13), (0, 10), (2, 12), (1, 11)],
        vec![(0, 10), (1, 11), (1, 99), (0, 98), (2, 12)],
    ] {
        for queries in [
            vec![0, 1, 2, 3, 4],
            vec![3, 2, 1, 0],
            vec![1, 1, 0, 3, 4, 2],
            vec![0, 0, 2, 0],
        ] {
            let mut lookup =
                ForwardLookup::new(|| rows.iter().copied(), |row: &(usize, usize)| row.0);
            for key in queries {
                assert_eq!(lookup.find(key), rows.iter().copied().find(|r| r.0 == key));
            }
        }
    }
}
#[test]
fn a_miss_after_an_exhausted_cursor_can_still_restart_for_lower_queries() {
    let rows = [(2, 20), (7, 70), (4, 40)];
    let mut lookup = ForwardLookup::new(|| rows.iter().copied(), |row: &(usize, usize)| row.0);
    for key in [2, 9, 4, 7, 0, 2] {
        assert_eq!(lookup.find(key), rows.iter().copied().find(|r| r.0 == key));
    }
    let mut empty = ForwardLookup::new(std::iter::empty::<usize>, |row: &usize| *row);
    assert_eq!(empty.find(0), None);
    assert_eq!(empty.find(1), None);
}

#[test]
fn repeated_queries_reuse_the_first_result_and_do_not_advance_the_cursor() {
    let rows = [(0, 10), (0, 99), (1, 11)];
    let visits = Cell::new(0);
    let mut lookup = ForwardLookup::new(
        || rows.iter().copied(),
        |row: &(usize, usize)| {
            visits.set(visits.get() + 1);
            row.0
        },
    );
    assert_eq!(lookup.find(0), Some((0, 10)));
    assert_eq!(lookup.find(0), Some((0, 10)));
    assert_eq!(visits.get(), 1);
    assert_eq!(lookup.find(1), Some((1, 11)));
    assert_eq!(visits.get(), 3);
    assert_eq!(lookup.find(3), None);
    assert_eq!(lookup.find(3), None);
    assert_eq!(visits.get(), 3);
    assert_eq!(lookup.find(0), Some((0, 10)));
    assert_eq!(lookup.find(0), Some((0, 10)));
    assert_eq!(visits.get(), 4);
}

#[test]
fn exhaustion_stops_at_the_first_none_even_for_a_non_fused_iterator() {
    let fresh = || {
        let mut position = 0;
        std::iter::from_fn(move || {
            position += 1;
            match position {
                1 => Some((0, 10)),
                3 => Some((2, 20)),
                _ => None,
            }
        })
    };
    let mut lookup = ForwardLookup::new(fresh, |row: &(usize, usize)| row.0);
    for key in [0, 1, 2, 0, 2, 2] {
        assert_eq!(lookup.find(key), fresh().find(|row| row.0 == key));
    }
}
