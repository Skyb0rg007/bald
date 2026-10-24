use bald_ragged_table::RaggedTable;
use std::cell::RefCell;

#[test]
fn unknown_length_iterator_preserves_shape_and_callback_order() {
    for rows in [0, 1, 2, 17, 513] {
        let lengths: Vec<_> = (0..rows).map(|i| (i * 73) % 19).collect();
        let events = RefCell::new(Vec::new());
        let source = lengths
            .iter()
            .enumerate()
            .map(|(row, &length)| {
                events.borrow_mut().push((0, row, length));
                length
            })
            .filter(|_| true); // No exact-size lower bound.
        let table = RaggedTable::from_fn(source, |row, column| {
            events.borrow_mut().push((1, row, column));
            row * 100 + column
        });
        let expected: Vec<Vec<_>> = lengths
            .iter()
            .enumerate()
            .map(|(row, &length)| (0..length).map(|column| row * 100 + column).collect())
            .collect();
        assert_eq!(table.row_count(), rows);
        assert_eq!(
            table.iter().collect::<Vec<_>>(),
            expected.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );
        let expected_events: Vec<_> = lengths
            .iter()
            .enumerate()
            .map(|(row, &length)| (0, row, length))
            .chain(
                lengths
                    .iter()
                    .enumerate()
                    .flat_map(|(row, &length)| (0..length).map(move |column| (1, row, column))),
            )
            .collect();
        assert_eq!(events.into_inner(), expected_events);
    }
}

#[test]
fn zero_sized_entries_still_invoke_each_coordinate() {
    let mut calls = Vec::new();
    let table = RaggedTable::from_fn([0, 2, 0, 3, 0], |row, column| {
        calls.push((row, column));
    });
    assert_eq!(
        table.iter().map(<[()]>::len).collect::<Vec<_>>(),
        [0, 2, 0, 3, 0]
    );
    assert_eq!(calls, [(1, 0), (1, 1), (3, 0), (3, 1), (3, 2)]);
}
