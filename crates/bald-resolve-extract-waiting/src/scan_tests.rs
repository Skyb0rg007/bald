use super::scan::Waiting;
use bald_resolve_scan_order::Visit;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

#[derive(Default)]
struct Reference {
    heap: BinaryHeap<Reverse<(u128, u64)>>,
    metadata: Vec<(Visit, u32)>,
}

impl Reference {
    fn push(&mut self, key: u128, target: u32, position: usize) -> (Visit, u32) {
        let pair = Visit::from_sweep_key(key);
        assert_eq!(pair.0.sweep_key(pair.1), key);
        self.metadata.resize(position + 1, Default::default());
        self.metadata[position] = pair;
        self.heap
            .push(Reverse((key, (u64::from(target) << 32) | position as u64)));
        pair
    }

    fn pop(&mut self) -> Option<(Visit, u32, usize)> {
        let Reverse((_, tie)) = self.heap.pop()?;
        let position = tie as u32 as usize;
        let (visit, sweep) = self.metadata[position];
        Some((visit, sweep, position))
    }
}

#[test]
fn full_width_priorities_match_original_metadata_queue() {
    let mut actual = Waiting::default();
    let mut original = Reference::default();
    for position in 0..70_001 {
        let p = position as u32;
        let key = if position % 13 == 0 {
            u128::MAX
        } else {
            (u128::from(p.rotate_left(17)) << 96)
                | (u128::from(p.wrapping_mul(2_654_435_761)) << 64)
                | (u128::from(u32::MAX - p) << 32)
                | u128::from(p.rotate_left(29))
        };
        let target = if position % 7 == 0 { u32::MAX } else { p % 101 };
        let pair = original.push(key, target, position);
        actual.push(pair, target as usize, position);
    }
    while !original.heap.is_empty() {
        assert_eq!(actual.pop(), original.pop());
    }
    assert_eq!(actual.pop(), None);
}

#[test]
fn equal_priority_smaller_ties_can_arrive_after_pop() {
    let mut actual = Waiting::default();
    let mut original = Reference::default();
    for position in 0..70_001 {
        let target = u32::MAX - position as u32;
        let pair = original.push(u128::MAX, target, position);
        actual.push(pair, target as usize, position);
        if position % 5 == 0 {
            assert_eq!(actual.pop(), original.pop());
        }
    }
    while !original.heap.is_empty() {
        assert_eq!(actual.pop(), original.pop());
    }
}

#[test]
fn backward_priorities_keep_current_and_future_entries() {
    let mut actual = Waiting::default();
    let mut original = Reference::default();
    for (position, key) in [10, 10, 20, 50, 3, 1, u128::MAX, 0].into_iter().enumerate() {
        if position == 4 || position == 6 {
            assert_eq!(actual.pop(), original.pop());
        }
        let pair = original.push(key, position as u32, position);
        actual.push(pair, position, position);
    }
    while !original.heap.is_empty() {
        assert_eq!(actual.pop(), original.pop());
    }
    assert_eq!(actual.pop(), None);
}
