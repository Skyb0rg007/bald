use bald_balanced_partition::order;

#[test]
fn swaps_gather_shared_utilities_and_keep_input_order_within_halves() {
    // Swapping 1 and 2 puts each utility in one half; the half holding the
    // first input comes first.
    assert_eq!(order(&[vec![1], vec![2], vec![1], vec![2]]), [0, 2, 1, 3]);
    // A utility every node has (here 0) contributes no gain.
    assert_eq!(order(&[vec![0, 1], vec![0, 2], vec![0, 1], vec![0, 2]]), [0, 2, 1, 3]);
    assert_eq!(order(&[vec![1], vec![1], vec![2], vec![2]]), [0, 1, 2, 3]);
    assert_eq!(order(&[vec![1], vec![2]]), [0, 1]);
    assert!(order(&[]).is_empty());
}
