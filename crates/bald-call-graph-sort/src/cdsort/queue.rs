//! Exact minimum-key queue with at most one live key per chain edge.
use super::Key;

pub(super) struct Queue {
    heap: Vec<Key>,
    positions: Vec<usize>,
}

impl Queue {
    pub(super) fn new(edges: usize) -> Self {
        Self { heap: Vec::with_capacity(edges), positions: vec![usize::MAX; edges] }
    }

    pub(super) fn insert(&mut self, key: Key) -> bool {
        let at = self.positions[key.3];
        if at != usize::MAX {
            assert!(self.heap[at] == key, "CDSort edge already has a different live key");
            return false;
        }
        let at = self.heap.len();
        self.heap.push(key);
        self.up(at, key);
        true
    }

    pub(super) fn remove(&mut self, key: &Key) -> bool {
        let at = self.positions[key.3];
        // As with BTreeSet, removing a stale key cannot remove its replacement.
        if at == usize::MAX || self.heap[at].cmp(key) != std::cmp::Ordering::Equal {
            return false;
        }
        self.remove_at(at);
        true
    }

    pub(super) fn pop_first(&mut self) -> Option<Key> {
        let key = *self.heap.first()?;
        self.remove_at(0);
        Some(key)
    }

    fn put(&mut self, at: usize, key: Key) {
        self.heap[at] = key;
        self.positions[key.3] = at;
    }

    fn up(&mut self, mut at: usize, key: Key) {
        while at != 0 {
            let parent = (at - 1) / 2;
            if self.heap[parent] <= key {
                break;
            }
            self.put(at, self.heap[parent]);
            at = parent;
        }
        self.put(at, key);
    }

    fn down(&mut self, mut at: usize, key: Key) {
        while at * 2 + 1 < self.heap.len() {
            let mut child = at * 2 + 1;
            if child + 1 < self.heap.len() && self.heap[child + 1] < self.heap[child] {
                child += 1;
            }
            if key <= self.heap[child] {
                break;
            }
            self.put(at, self.heap[child]);
            at = child;
        }
        self.put(at, key);
    }

    fn remove_at(&mut self, at: usize) {
        self.positions[self.heap[at].3] = usize::MAX;
        let tail = self.heap.pop().unwrap();
        if at < self.heap.len() {
            if at != 0 && tail < self.heap[(at - 1) / 2] {
                self.up(at, tail);
            } else {
                self.down(at, tail);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Key, Queue};
    use std::collections::BTreeSet;

    #[test]
    fn operation_trace_matches_ordered_set_with_stale_keys_and_float_ties() {
        assert_eq!(std::mem::size_of::<Key>(), std::mem::size_of::<(f64, u64, u64, usize)>());
        let mut queue = Queue::new(64);
        let stale = Key::new(0.0, 0, 0, 0);
        let replacement = Key::new(-0.0, 0, 0, 0);
        queue.insert(stale);
        queue.remove(&stale);
        queue.insert(replacement);
        assert!(!queue.remove(&stale));
        assert!(queue.pop_first() == Some(replacement));
        let mut reference = BTreeSet::new();
        let mut live = [None; 64];
        let mut seed = 0x8372_4918_abe4_u64;
        let scores = [0.0, -0.0, 1.0, 1.0 + f64::EPSILON, f64::INFINITY, f64::NEG_INFINITY, f64::NAN];
        for step in 0..20000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let edge = (seed >> 32) as usize % live.len();
            if step % 3 == 0 {
                let actual = queue.pop_first();
                let expected = reference.pop_first();
                assert!(actual == expected);
                if let Some(key) = actual {
                    live[key.3] = None;
                }
            } else {
                let old = live[edge];
                if let Some(key) = old {
                    assert_eq!(queue.remove(&key), reference.remove(&key));
                }
                let score = if step % 13 == 0 { f64::from_bits(seed) } else { scores[step % scores.len()] };
                let key = Key::new(score, seed % 11, seed % 17, edge);
                for bits in [0, 0x7ff0_0000_0000_0000, 0x7ff0_0000_0000_0001, 0x7ff8_0000_0000_1234, seed]
                    .into_iter()
                    .flat_map(|bits| [bits, bits ^ (1 << 63)])
                {
                    let other = f64::from_bits(bits);
                    for ids in [(key.1, key.2, key.3), (0, 0, 0), (u64::MAX, u64::MAX, 63)] {
                        let expected = (-score).total_cmp(&-other).then((key.1, key.2, key.3).cmp(&ids));
                        assert_eq!(key.cmp(&Key::new(other, ids.0, ids.1, ids.2)), expected);
                    }
                }
                assert_eq!(queue.insert(key), reference.insert(key));
                assert!(!queue.insert(key));
                live[edge] = Some(key);
                if let Some(stale) = old {
                    let removed = reference.remove(&stale);
                    assert_eq!(queue.remove(&stale), removed);
                    if removed {
                        live[edge] = None;
                    }
                }
            }
            assert!(queue.heap.len() <= live.len());
            assert!(queue.heap.first() == reference.first());
        }
        while let Some(expected) = reference.pop_first() {
            assert!(queue.pop_first() == Some(expected));
        }
        assert!(queue.pop_first().is_none());
    }
}
