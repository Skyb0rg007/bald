use super::View;

#[test]
fn old_and_replayed_edges_form_the_exact_live_owner_group() {
    let current = [(0, 1), (0, 3), (51, 0), (51, 3), (51, 8), (75, 1)];
    let view = View {
        inline: &[(2, 0)],
        objects: &[0, 1, 2, 3],
        overflow: &[],
        current: &current,
        count: 10,
    };
    let users = view.lookup(51, Some(2)).unwrap();
    assert!(!users.rooted);
    assert_eq!(users.objects, [0, 2, 3, 8]);
    assert_eq!(view.lookup(75, None).unwrap().objects, [1]);
    assert!(view.lookup(52, None).unwrap().objects.is_empty());
    assert!(view.lookup(51, Some(9)).is_none());
}
#[test]
fn high_degree_roots_and_corrupt_extents_cannot_be_lost() {
    let bytes = bald_pe_incr_dependencies::encode(vec![(8, true, (0..64).collect())]);
    let current: Vec<_> = (0..64)
        .map(|oi| (0, oi))
        .chain([(99, 15), (99, 30)])
        .collect();
    let view = View {
        inline: &[],
        objects: &[],
        overflow: &bytes,
        current: &current,
        count: 64,
    };
    let users = view.lookup(99, Some(8)).unwrap();
    assert!(users.rooted);
    assert_eq!(users.objects, [15, 30]);
    assert!(
        View {
            overflow: &bytes[..24],
            ..view
        }
        .lookup(99, Some(8))
        .is_none()
    );
    let bad = View {
        inline: &[(8, 1)],
        objects: &[],
        overflow: &[],
        current: &[],
        count: 1,
    };
    assert!(bad.lookup(99, Some(8)).is_none());
    assert!(
        View {
            current: &[(99, 1)],
            ..bad
        }
        .lookup(99, None)
        .is_none()
    );
}
