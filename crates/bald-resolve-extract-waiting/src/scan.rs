//! GNU scan priorities with an inline minimum and heap-backed remaining ties.

use bald_resolve_scan_order::Visit;
use std::collections::{BTreeMap, VecDeque};

/// One bucket's `(member, position)` ties. One pending reference needs no
/// allocation; the rest group by member, so a member that became live drops
/// all its remaining references at once.
#[derive(Default)]
struct Ties {
    first: Option<u64>,
    rest: BTreeMap<u32, VecDeque<u32>>,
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
                self.stash(first);
                self.first = Some(tie);
            }
            Some(_) => self.stash(tie),
        }
    }
    /// Positions mostly arrive in increasing order: append, else insert.
    fn stash(&mut self, tie: u64) {
        let (target, position) = ((tie >> 32) as u32, tie as u32);
        let positions = self.rest.entry(target).or_default();
        if positions.back().is_none_or(|&last| last < position) {
            positions.push_back(position);
        } else {
            let at = positions.partition_point(|&other| other < position);
            positions.insert(at, position);
        }
    }
    #[inline]
    fn pop(&mut self) -> Option<u64> {
        let first = self.first?;
        self.first = self.take_least();
        Some(first)
    }
    fn take_least(&mut self) -> Option<u64> {
        let mut entry = self.rest.first_entry()?;
        let target = *entry.key();
        let positions = entry.get_mut();
        let position = positions.pop_front()?;
        if positions.is_empty() {
            entry.remove();
        }
        Some((u64::from(target) << 32) | u64::from(position))
    }
    /// Drop every remaining tie of `target`.
    fn discard(&mut self, target: u32) {
        self.rest.remove(&target);
        if self.first.is_some_and(|first| (first >> 32) as u32 == target) {
            self.first = self.take_least();
        }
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
                let previous = self.later.insert(self.priority, std::mem::take(&mut self.current));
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
    /// Drop the current visit's remaining references to `target`: popping
    /// them, in a row, would only repeat this visit for a live member.
    #[inline]
    pub fn discard_current(&mut self, target: usize) {
        self.current.discard(target as u32);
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
