//! Distinct-fragment sketches filled while the merge scan hashes each
//! fragment, so the giant-link dedup can size its tables without a second
//! pass over every fragment record.
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::cardinality::Cardinality;
use crate::{LARGE_MERGE_SHARDS, shard_of};

const NAMES: usize = 8;
const REGISTERS: usize = 512;

/// Per output name and content shard, the estimate dedup would compute.
pub type NameEstimates<'link> = Vec<(&'link [u8], Vec<Cardinality>)>;

pub struct ScanSketches<'link> {
    names: [OnceLock<&'link [u8]>; NAMES],
    adding: Mutex<()>,
    /// `NAMES * LARGE_MERGE_SHARDS` HyperLogLog register sets. Registers
    /// saturate after a few hundred inserts, so nearly every insert is a
    /// shared read and the rare raise contends little.
    registers: Box<[AtomicU8]>,
    complete: AtomicBool,
}

impl Default for ScanSketches<'_> {
    fn default() -> Self {
        Self {
            names: Default::default(),
            adding: Mutex::new(()),
            registers: (0..NAMES * LARGE_MERGE_SHARDS * REGISTERS)
                .map(|_| AtomicU8::new(0))
                .collect(),
            complete: AtomicBool::new(true),
        }
    }
}

impl<'link> ScanSketches<'link> {
    /// The sketch slot of a canonical output name. Past the slot limit the
    /// sketches are incomplete and dedup estimates with its own pass.
    pub fn slot(&self, name: &'link [u8]) -> Option<usize> {
        let find = || {
            self.names
                .iter()
                .map_while(OnceLock::get)
                .position(|&known| std::ptr::eq(known, name) || known == name)
        };
        if let Some(slot) = find() {
            return Some(slot);
        }
        let _adding = self.adding.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = find() {
            return Some(slot);
        }
        let Some(slot) = self.names.iter().position(|n| n.get().is_none()) else {
            self.mark_incomplete();
            return None;
        };
        let _ = self.names[slot].set(name);
        Some(slot)
    }

    #[inline]
    pub fn insert(&self, slot: usize, hash: u64) {
        let (index, value) = Cardinality::register_of(hash);
        let set = slot * LARGE_MERGE_SHARDS + shard_of::<LARGE_MERGE_SHARDS>(hash);
        let register = &self.registers[set * REGISTERS + index];
        if register.load(Ordering::Relaxed) < value {
            register.fetch_max(value, Ordering::Relaxed);
        }
    }

    /// Some fragments reached dedup without passing an insert (a cached scan,
    /// for instance), so the sketches would underestimate.
    pub fn mark_incomplete(&self) {
        self.complete.store(false, Ordering::Relaxed);
    }

    /// The finished estimates, if every scanned fragment was inserted.
    pub fn estimates(&self) -> Option<NameEstimates<'link>> {
        if !self.complete.load(Ordering::Relaxed) {
            return None;
        }
        let sets: Vec<Cardinality> = self
            .registers
            .chunks(REGISTERS)
            .map(|set| {
                let mut registers = [0u8; REGISTERS];
                for (to, from) in registers.iter_mut().zip(set) {
                    *to = from.load(Ordering::Relaxed);
                }
                Cardinality::from_registers(registers)
            })
            .collect();
        Some(
            self.names
                .iter()
                .map_while(OnceLock::get)
                .zip(sets.chunks(LARGE_MERGE_SHARDS))
                .map(|(&name, shards)| (name, shards.to_vec()))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ScanSketches;
    use crate::cardinality::Cardinality;
    use crate::{LARGE_MERGE_SHARDS, shard_of};
    #[test]
    fn sketches_match_per_shard_estimates() {
        let sketches = ScanSketches::default();
        let names: [&[u8]; 2] = [b".debug_str", b".rodata.str1.1"];
        let mut expected = vec![vec![Cardinality::default(); LARGE_MERGE_SHARDS]; 2];
        for value in 0..50_000u64 {
            let hash = value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let slot = sketches.slot(names[value as usize % 2]).unwrap();
            sketches.insert(slot, hash);
            expected[slot][shard_of::<LARGE_MERGE_SHARDS>(hash)].insert(hash);
        }
        let estimates = sketches.estimates().unwrap();
        assert_eq!(estimates.len(), 2);
        for (slot, (name, shards)) in estimates.iter().enumerate() {
            assert_eq!(*name, names[slot]);
            for (got, want) in shards.iter().zip(&expected[slot]) {
                assert_eq!(got.capacity(), want.capacity());
            }
        }
        sketches.mark_incomplete();
        assert!(sketches.estimates().is_none());
    }
}
