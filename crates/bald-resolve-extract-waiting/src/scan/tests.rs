use super::Ties;

#[test]
fn singleton_avoids_allocation_and_promoted_storage_survives_repeated_churn() {
    let mut ties = Ties::default();
    for tie in [0, u64::MAX, 1] {
        ties.push(tie);
        assert_eq!(ties.rest.capacity(), 0);
        assert_eq!(ties.pop(), Some(tie));
        assert!(ties.is_empty());
    }
    ties.push(7);
    ties.push(2);
    let capacity = ties.rest.capacity();
    assert!(capacity > 0);
    for round in 0..1000 {
        assert_eq!(ties.pop(), Some(2));
        assert_eq!(ties.pop(), Some(7));
        assert!(ties.pop().is_none());
        assert_eq!(ties.rest.capacity(), capacity);
        if round % 2 == 0 {
            ties.push(7);
            ties.push(2);
        } else {
            ties.push(2);
            ties.push(7);
        }
        assert_eq!(ties.rest.capacity(), capacity);
    }
}
