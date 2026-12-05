//! State and provider storage for indexed archive-name handles.
use rayon::prelude::*;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU8, Ordering};

pub mod seen;

#[derive(Default)]
pub struct StatePair {
    pub regular: AtomicU8,
    pub shared: AtomicU8,
}

/// Slots from which [`Slots::new`] fills its buffers in parallel.
const PARALLEL_FILL: usize = 1 << 18;

/// Immutable provider records and independently mutable, compact state pairs.
/// Builders receive disjoint metadata slices; handles are published only after
/// construction and alias insertion, so no address needs to survive growth.
pub struct Slots<T> {
    states: Vec<StatePair>,
    metadata: Vec<Option<T>>,
}
impl<T: Copy + Send + Sync> Slots<T> {
    pub fn new(count: usize) -> Self {
        // For small tables a linear fill beats scheduling parallel collects ahead
        // of the shard jobs; large tables fill in parallel.
        if count >= PARALLEL_FILL {
            return Self {
                states: (0..count).into_par_iter().map(|_| StatePair::default()).collect(),
                metadata: (0..count).into_par_iter().map(|_| None).collect(),
            };
        }
        Self {
            states: (0..count).map(|_| StatePair::default()).collect(),
            metadata: (0..count).map(|_| None).collect(),
        }
    }
    pub fn metadata_parts(&mut self, capacities: &[usize]) -> Vec<(usize, &mut [Option<T>])> {
        let mut rest = self.metadata.as_mut_slice();
        let mut start = 0;
        let mut parts = Vec::with_capacity(capacities.len());
        for &capacity in capacities {
            let (part, tail) = rest.split_at_mut(capacity);
            parts.push((start, part));
            rest = tail;
            start += capacity;
        }
        assert!(rest.is_empty());
        parts
    }
    #[inline]
    pub fn state(&self, index: usize) -> &StatePair {
        &self.states[index]
    }
    /// The byte offset of one of the state cells, unique among them and
    /// below [`Self::state_offset_bound`]; None for any other cell.
    #[inline]
    pub fn state_offset(&self, state: &AtomicU8) -> Option<usize> {
        let base = self.states.as_ptr() as usize;
        let at = std::ptr::from_ref(state) as usize;
        let offset = at.checked_sub(base)?;
        (offset < self.state_offset_bound()).then_some(offset)
    }
    pub fn state_offset_bound(&self) -> usize {
        self.states.len() * std::mem::size_of::<StatePair>()
    }
    #[inline]
    pub fn metadata(&self, index: usize) -> &T {
        self.metadata[index].as_ref().expect("initialized archive-name slot")
    }
    pub fn set_metadata(&mut self, index: usize, metadata: T) {
        self.metadata[index] = Some(metadata);
    }
    pub fn push(&mut self, metadata: T) -> usize {
        let index = self.states.len();
        self.states.push(StatePair::default());
        self.metadata.push(Some(metadata));
        index
    }
    pub fn reset_states(&self) {
        self.states.par_iter().for_each(|pair| {
            pair.regular.store(0, Ordering::Relaxed);
            pair.shared.store(0, Ordering::Relaxed);
        });
    }

    /// Exclusive bound for the nonzero keys produced from these slots.
    pub fn key_bound(&self) -> usize {
        self.states.len() + 1
    }
}

/// A computation-local ordinal with cached provider flags, never a persisted
/// symbol ID. Checked packing preserves a nonzero niche for optional handles.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct NameOrdinal(NonZeroUsize);
impl NameOrdinal {
    pub fn new(index: usize, multi: bool, dup: bool) -> Option<Self> {
        let value = index.checked_add(1)?.checked_mul(4)?;
        NonZeroUsize::new(value | usize::from(multi) | (usize::from(dup) << 1)).map(Self)
    }
    /// Add monotone provider flags without changing the stored ordinal.
    #[inline]
    pub fn with_flags(self, multi: bool, dup: bool) -> Self {
        Self(NonZeroUsize::new(self.0.get() | usize::from(multi) | (usize::from(dup) << 1)).unwrap())
    }
    #[inline]
    pub fn index(self) -> usize {
        self.key() - 1
    }
    #[inline]
    pub fn key(self) -> usize {
        self.0.get() >> 2
    }
    #[inline]
    pub fn multi(self) -> bool {
        self.0.get() & 1 != 0
    }
    #[inline]
    pub fn dup(self) -> bool {
        self.0.get() & 2 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_do_not_change_identity_and_overflow_is_checked() {
        for index in [0, 1, 255, usize::MAX / 4 - 1] {
            for multi in [false, true] {
                for dup in [false, true] {
                    let ordinal = NameOrdinal::new(index, multi, dup).unwrap();
                    assert_eq!(ordinal.index(), index);
                    assert_eq!(ordinal.key(), index + 1);
                    assert_eq!((ordinal.multi(), ordinal.dup()), (multi, dup));
                }
            }
        }
        assert!(NameOrdinal::new(usize::MAX / 4, false, false).is_none());
        assert!(NameOrdinal::new(usize::MAX, false, false).is_none());
    }
    #[test]
    fn disjoint_build_growth_and_reset_preserve_state_associations() {
        let mut slots = Slots::new(4);
        assert_eq!(slots.key_bound(), 5);
        for (start, part) in slots.metadata_parts(&[1, 0, 3]) {
            for (index, value) in part.iter_mut().enumerate() {
                *value = Some(start + index);
            }
        }
        for i in 4..2048 {
            assert_eq!(slots.push(i), i);
        }
        assert_eq!(slots.key_bound(), 2049);
        for i in 0..2048 {
            assert_eq!(*slots.metadata(i), i);
            slots.state(i).regular.store((i % 4) as u8, Ordering::Relaxed);
            slots.state(i).shared.store((i % 3) as u8, Ordering::Relaxed);
        }
        let moved = slots;
        for i in 0..2048 {
            assert_eq!(moved.state(i).regular.load(Ordering::Relaxed), (i % 4) as u8);
            assert_eq!(moved.state(i).shared.load(Ordering::Relaxed), (i % 3) as u8);
        }
        moved.reset_states();
        for i in 0..2048 {
            assert_eq!(moved.state(i).regular.load(Ordering::Relaxed), 0);
            assert_eq!(moved.state(i).shared.load(Ordering::Relaxed), 0);
            assert_eq!(*moved.metadata(i), i);
        }
    }
}
