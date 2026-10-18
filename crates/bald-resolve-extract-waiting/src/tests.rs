use super::Waiting;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

#[test]
fn peeking_allows_an_intervening_root_to_insert_an_earlier_input() {
    let mut queue = Waiting::new(4098);
    assert_eq!(queue.pop(), None);
    queue.push((4097, 0));
    assert_eq!(queue.peek(), Some((4097, 0)));
    queue.push((1, 1));
    assert_eq!(queue.pop(), Some((1, 1)));
    queue.push((0, 2));
    assert_eq!(queue.pop(), Some((0, 2)));
    assert_eq!(queue.pop(), Some((4097, 0)));
    assert_eq!(queue.pop(), None);
}

#[test]
fn interleaved_priorities_and_fifo_ties_match_a_lexicographic_heap() {
    let mut queue = Waiting::new(4098);
    let mut heap = BinaryHeap::new();
    let mut state = 0x7a8b_2c9du64;
    for position in 0..100_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if state & 3 != 0 || heap.is_empty() {
            let input = (state as usize) % 4098;
            queue.push((input, position));
            heap.push(Reverse((input, position)));
        } else {
            assert_eq!(queue.pop(), heap.pop().map(|key| key.0));
        }
        assert_eq!(queue.peek(), heap.peek().map(|key| key.0));
    }
    while let Some(Reverse(key)) = heap.pop() {
        assert_eq!(queue.pop(), Some(key));
    }
    assert_eq!(queue.pop(), None);
}

#[test]
fn bitmap_boundaries_and_recycled_nodes_keep_memory_bounded() {
    let mut queue = Waiting::new(4098);
    for position in 0..10_000 {
        for input in [4097, 4096, 4095, 65, 64, 63, 0] {
            queue.push((input, position));
        }
        for input in [0, 63, 64, 65, 4095, 4096, 4097] {
            assert_eq!(queue.pop(), Some((input, position)));
        }
    }
    assert_eq!(queue.nodes.len(), 7);
    assert_eq!(Waiting::new(0).peek(), None);
}
