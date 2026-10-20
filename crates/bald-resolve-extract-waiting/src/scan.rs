//! GNU scan priorities with a compact tie heap for each visit and sweep.

use bald_resolve_scan_order::Visit;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

/// Exact `(visit, sweep, member, position)` order. Most references share a
/// visit, so heap maintenance moves only their member/position ties.
#[derive(Default)]
pub struct Waiting {
    priority: u128,
    current: BinaryHeap<Reverse<u64>>,
    later: BTreeMap<u128, BinaryHeap<Reverse<u64>>>,
}

impl Waiting {
    #[inline]
    pub fn push(&mut self, (visit, sweep): (Visit, u32), target: usize, position: usize) {
        let priority = visit.sweep_key(sweep);
        let tie = Reverse(((target as u64) << 32) | position as u64);
        if priority == self.priority {
            self.current.push(tie);
        } else if self.current.is_empty() && self.later.is_empty() {
            self.priority = priority;
            self.current.push(tie);
        } else if priority < self.priority {
            // Preserve backward priorities too; no monotone-key assumption.
            if !self.current.is_empty() {
                let previous = self
                    .later
                    .insert(self.priority, std::mem::take(&mut self.current));
                debug_assert!(previous.is_none());
            }
            self.priority = priority;
            self.current.push(tie);
        } else {
            self.later.entry(priority).or_default().push(tie);
        }
    }

    #[inline]
    pub fn pop(&mut self) -> Option<(Visit, u32, usize)> {
        if self.current.is_empty() {
            let (priority, current) = self.later.pop_first()?;
            self.priority = priority;
            self.current = current;
        }
        let Reverse(tie) = self.current.pop()?;
        let (visit, sweep) = Visit::from_sweep_key(self.priority);
        Some((visit, sweep, tie as u32 as usize))
    }
}
