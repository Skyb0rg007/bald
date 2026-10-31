use bald_input_patch_spans::union::{RegularWindows, WindowUnion, WindowView};

fn pairs(view: WindowView<'_>) -> Vec<(usize, usize)> {
    view.iter().map(|w| (w.start, w.end)).collect()
}

#[test]
fn compact_geometry_and_every_subview_match_explicit_ranges() {
    for first in [0, 1, 7, 64] {
        for stride in [8, 9, 16, 33] {
            for count in [1, 2, 17, 65] {
                let len = first + (count - 1) * stride + 8;
                let regular = RegularWindows::new(first, stride, count, len).unwrap();
                let expected: Vec<_> = (0..count)
                    .map(|i| (first + i * stride, first + i * stride + 8))
                    .collect();
                let explicit = WindowUnion::from_pairs(expected.clone());
                let compact = WindowUnion::Regular(regular);
                assert_eq!(pairs(compact.view()), expected);
                assert!(compact.explicit().is_none());
                assert_eq!(regular.view().iter().next_back().unwrap().end, len);
                assert!(regular.view().get(count).is_none());
                for start in 0..=count {
                    for end in start..=count {
                        assert_eq!(
                            pairs(regular.view().slice(start..end)),
                            pairs(explicit.view().slice(start..end))
                        );
                    }
                }
                for at in 0..=len {
                    assert_eq!(
                        regular.view().partition_point(|w| w.end <= at),
                        explicit.view().partition_point(|w| w.end <= at)
                    );
                }
                assert_eq!(
                    compact
                        .into_explicit()
                        .iter()
                        .map(|w| (w.start, w.end))
                        .collect::<Vec<_>>(),
                    expected
                );
            }
        }
    }
}

#[test]
fn regular_geometry_rejects_empty_overlap_overflow_and_out_of_bounds() {
    for (first, stride, count, len) in [
        (0, 16, 0, 32),
        (0, 7, 2, 32),
        (0, 16, 3, 39),
        (usize::MAX, 8, 1, usize::MAX),
        (usize::MAX - 7, 8, 1, usize::MAX),
        (0, usize::MAX, 2, usize::MAX),
        (0, 16, usize::MAX, usize::MAX),
    ] {
        assert!(RegularWindows::new(first, stride, count, len).is_none());
    }
    let last = RegularWindows::new(usize::MAX - 8, usize::MAX, 1, usize::MAX).unwrap();
    assert_eq!(last.view().get(0).unwrap().end, usize::MAX);
    assert!(last.view().slice(1..1).is_empty());
    assert!(last.view().get(usize::MAX).is_none());
}
