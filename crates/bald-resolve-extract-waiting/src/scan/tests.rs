use super::Ties;

fn tie(target: u32, position: u32) -> u64 {
    (u64::from(target) << 32) | u64::from(position)
}

#[test]
fn singleton_stays_inline_and_churn_keeps_order() {
    let mut ties = Ties::default();
    for tie in [0, u64::MAX, 1] {
        ties.push(tie);
        assert!(ties.rest.is_empty());
        assert_eq!(ties.pop(), Some(tie));
        assert!(ties.is_empty());
    }
    for round in 0..1000 {
        if round % 2 == 0 {
            ties.push(7);
            ties.push(2);
        } else {
            ties.push(2);
            ties.push(7);
        }
        assert_eq!(ties.pop(), Some(2));
        assert_eq!(ties.pop(), Some(7));
        assert!(ties.pop().is_none());
    }
}

#[test]
fn ties_pop_in_member_then_position_order_from_any_arrival_order() {
    let mut ties = Ties::default();
    let mut expected = Vec::new();
    for step in 0..5000u32 {
        let target = step.wrapping_mul(2_654_435_761) % 37;
        let position = step.wrapping_mul(40_503) % 10_007;
        let value = tie(target, position);
        if !expected.contains(&value) {
            expected.push(value);
            ties.push(value);
        }
    }
    expected.sort_unstable();
    let popped: Vec<u64> = std::iter::from_fn(|| ties.pop()).collect();
    assert_eq!(popped, expected);
}

#[test]
fn discard_drops_exactly_one_members_remaining_ties() {
    let mut ties = Ties::default();
    for value in [tie(3, 9), tie(1, 4), tie(3, 2), tie(5, 1), tie(1, 8), tie(3, 5)] {
        ties.push(value);
    }
    assert_eq!(ties.pop(), Some(tie(1, 4)));
    // The inline least tie belongs to member 1.
    ties.discard(1);
    assert_eq!(ties.pop(), Some(tie(3, 2)));
    // Member 3's remaining ties sit behind the inline one.
    ties.push(tie(2, 7));
    ties.discard(3);
    assert_eq!(ties.pop(), Some(tie(2, 7)));
    assert_eq!(ties.pop(), Some(tie(5, 1)));
    assert!(ties.pop().is_none());
    ties.discard(5);
    assert!(ties.is_empty());
}
