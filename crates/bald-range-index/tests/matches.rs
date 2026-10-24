use bald_range_index::Index;
use std::ops::Range;

fn matching(index: &Index, range: Range<usize>) -> std::vec::IntoIter<usize> {
    index.overlapping(range).into_iter()
}

#[test]
fn ordered_results_match_a_linear_overlap_oracle() {
    for limit in [1usize, 2, 63, 64, 65, 128, usize::MAX] {
        for count in [0, 1, 16, 63, 64, 65, 300] {
            let ranges: Vec<_> = (0..count)
                .map(|i| {
                    let start = i * 811 % 3000;
                    let id = if limit == usize::MAX && i % 3 == 0 {
                        usize::MAX
                    } else {
                        (i * 13 + 7) % limit
                    };
                    (start..start + i * 97 % 700, id)
                })
                .collect();
            let index = Index::new(ranges.clone());
            for start in (0..4000).step_by(17) {
                for length in [0, 1, 4, 61, 5000] {
                    let query = start..start + length;
                    let mut expected: Vec<_> = ranges
                        .iter()
                        .filter(|(r, _)| {
                            !r.is_empty()
                                && !query.is_empty()
                                && r.start < query.end
                                && query.start < r.end
                        })
                        .map(|(_, id)| *id)
                        .collect();
                    expected.sort_unstable();
                    expected.dedup();
                    assert_eq!(
                        matching(&index, query.clone()).collect::<Vec<_>>(),
                        expected
                    );
                }
            }
        }
    }
}

#[test]
fn full_width_ids_and_empty_ranges_are_checked() {
    for ids in [[0, 63], [63, 64], [64, usize::MAX]] {
        let index = Index::new([(0..10, ids[0]), (1..3, ids[1]), (1..2, ids[0])]);
        assert_eq!(matching(&index, 1..2).collect::<Vec<_>>(), ids);
        assert!(matching(&index, 10..10).next().is_none());
        assert!(
            matching(&index, std::ops::Range { start: 5, end: 3 })
                .next()
                .is_none()
        );
        assert!(
            matching(&index, usize::MAX - 1..usize::MAX)
                .next()
                .is_none()
        );
    }
    let index = Index::new([(0..0, usize::MAX), (usize::MAX - 1..usize::MAX, 63)]);
    let mut hits = matching(&index, usize::MAX - 1..usize::MAX);
    assert_eq!(hits.next(), Some(63));
    assert_eq!(hits.next(), None);
    assert_eq!(hits.next(), None);
}

#[test]
fn all_sixty_four_ids_are_emitted_in_order() {
    let index = Index::new((0..64).rev().map(|id| (0..1, id)));
    assert_eq!(
        matching(&index, 0..1).collect::<Vec<_>>(),
        (0..64).collect::<Vec<_>>()
    );
}
