//! GNU scan priorities with an inline minimum and heap-backed remaining ties.

use bald_resolve_scan_order::Visit;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

/// One pending reference needs no allocation or heap operation. Once promoted,
/// the remainder keeps its capacity even when subsequent buckets have one tie.
#[derive(Default)]
struct Ties {
    first: Option<u64>,
    rest: BinaryHeap<Reverse<u64>>,
}
impl Ties {
    #[inline]
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    #[inline]
    fn push(&mut self, tie: u64) {
        match self.first {
            None => self.first = Some(tie),
            Some(first) if tie < first => {
                self.rest.push(Reverse(first));
                self.first = Some(tie);
            }
            Some(_) => self.rest.push(Reverse(tie)),
        }
    }
    #[inline]
    fn pop(&mut self) -> Option<u64> {
        let first = self.first?;
        self.first = self.rest.pop().map(|Reverse(tie)| tie);
        Some(first)
    }
}

/// Exact `(visit, sweep, member, position)` order. Most references share a
/// visit, so heap maintenance moves only their member/position ties.
#[derive(Default)]
pub struct Waiting {
    priority: u128,
    current: Ties,
    later: BTreeMap<u128, Ties>,
}

impl Waiting {
    #[inline]
    pub fn push(&mut self, (visit, sweep): (Visit, u32), target: usize, position: usize) {
        let priority = visit.sweep_key(sweep);
        let tie = ((target as u64) << 32) | position as u64;
        if priority == self.priority {
            self.current.push(tie);
        } else {
            self.push_other(priority, tie);
        }
    }
    #[cold]
    #[inline(never)]
    fn push_other(&mut self, priority: u128, tie: u64) {
        if self.current.is_empty() && self.later.is_empty() {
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
            self.refill()?;
        }
        let tie = self.current.pop()?;
        let (visit, sweep) = Visit::from_sweep_key(self.priority);
        Some((visit, sweep, tie as u32 as usize))
    }
    #[cold]
    #[inline(never)]
    fn refill(&mut self) -> Option<()> {
        let (priority, current) = self.later.pop_first()?;
        self.priority = priority;
        self.current = current;
        Some(())
    }
}

#[cfg(test)]
mod tests;
