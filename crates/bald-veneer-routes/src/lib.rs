//! Sharded redirects for range-extension veneers and branch chains.

pub mod calls;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod dense;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod policy;

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

const SHARD_BITS: u32 = 6;
const SHARDS: usize = 1 << SHARD_BITS;
/// Below this, one map is filled directly.
const PARALLEL_MIN: usize = 1 << 16;

#[derive(Clone, Debug, Default)]
pub struct VeneerRoutes {
    shards: Vec<FxHashMap<u64, u64>>,
    /// The routes of sites whose address OVERLAY members share, by the
    /// site's file offset; the address maps to `ALIASED`.
    aliased: FxHashMap<u64, u64>,
}

/// What a site's address maps to when OVERLAY members share it: its route
/// is under its file offset (see [`VeneerRoutes::get_at`]).
pub const ALIASED: u64 = u64::MAX;

/// A validated shard array, borrowed once outside a relocation loop.
#[derive(Clone, Copy)]
pub struct ShardedLookup<'a>(&'a [FxHashMap<u64, u64>; SHARDS]);
impl ShardedLookup<'_> {
    #[inline(always)]
    pub fn get(self, site: u64) -> Option<u64> {
        self.0[shard_of(site)].get(&site).copied()
    }
}

#[inline]
fn shard_of(site: u64) -> usize {
    // Branch sites are 4-byte aligned; mix the rest so dense runs spread.
    ((site >> 2).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - SHARD_BITS)) as usize
}

impl VeneerRoutes {
    #[inline]
    pub fn lookup(&self) -> Option<ShardedLookup<'_>> {
        Some(ShardedLookup(self.shards.as_slice().try_into().ok()?))
    }

    /// Build from (site, veneer) pairs. A repeated site keeps its last pair,
    /// as sequential insertion would.
    pub fn from_pairs(pairs: &[(u64, u64)]) -> Self {
        Self::from_parts(&[pairs])
    }

    /// Build from the concatenation of `parts`, without copying them into
    /// one list first.
    pub fn from_parts<P: AsRef<[(u64, u64)]> + Sync>(parts: &[P]) -> Self {
        let len: usize = parts.iter().map(|part| part.as_ref().len()).sum();
        if len < PARALLEL_MIN {
            let mut shards = vec![FxHashMap::default(); SHARDS];
            for &(site, veneer) in parts.iter().flat_map(|part| part.as_ref()) {
                shards[shard_of(site)].insert(site, veneer);
            }
            return Self {
                shards,
                aliased: FxHashMap::default(),
            };
        }
        // Bucket fixed-size chunks by shard, then fill each shard from the
        // chunks in order.
        let chunks: Vec<&[(u64, u64)]> = parts
            .iter()
            .flat_map(|part| part.as_ref().chunks(PARALLEL_MIN))
            .collect();
        let buckets: Vec<Vec<Vec<(u64, u64)>>> = chunks
            .par_iter()
            .map(|chunk| {
                let mut buckets = vec![Vec::new(); SHARDS];
                for &(site, veneer) in *chunk {
                    buckets[shard_of(site)].push((site, veneer));
                }
                buckets
            })
            .collect();
        let shards = (0..SHARDS)
            .into_par_iter()
            .map(|shard| {
                let len = buckets.iter().map(|chunk| chunk[shard].len()).sum();
                let mut map = FxHashMap::with_capacity_and_hasher(len, Default::default());
                for chunk in &buckets {
                    map.extend(chunk[shard].iter().copied());
                }
                map
            })
            .collect();
        Self {
            shards,
            aliased: FxHashMap::default(),
        }
    }

    /// These routes, with (file offset, veneer) routes of sites whose
    /// address OVERLAY members share (their addresses map to `ALIASED`).
    #[must_use]
    pub fn with_aliased(self, aliased: impl IntoIterator<Item = (u64, u64)>) -> Self {
        Self {
            aliased: aliased.into_iter().collect(),
            ..self
        }
    }

    /// The route of the site at address `site`, whose file offset `offset`
    /// gives is asked for only where OVERLAY members share the address.
    #[inline]
    pub fn get_at(&self, site: u64, offset: impl FnOnce() -> u64) -> Option<u64> {
        match self.get(site) {
            Some(ALIASED) => self.aliased.get(&offset()).copied(),
            route => route,
        }
    }

    #[inline]
    pub fn get(&self, site: u64) -> Option<u64> {
        if self.shards.is_empty() {
            return None;
        }
        self.shards[shard_of(site)].get(&site).copied()
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(FxHashMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(FxHashMap::is_empty)
    }

    /// Every (site, value) pair, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.shards
            .iter()
            .flat_map(|shard| shard.iter().map(|(&site, &value)| (site, value)))
    }

    /// Each site's value replaced by `f(site, value)`, dropping the sites it
    /// maps to `None`; the shards are rebuilt in parallel. Aliased routes
    /// are dropped: only branch chains, which have none, are filtered.
    pub fn filter_map(&self, f: impl Fn(u64, u64) -> Option<u64> + Sync) -> Self {
        Self {
            aliased: FxHashMap::default(),
            shards: self
                .shards
                .par_iter()
                .map(|shard| {
                    shard
                        .iter()
                        .filter_map(|(&site, &value)| Some((site, f(site, value)?)))
                        .collect()
                })
                .collect(),
        }
    }
}

/// A group's distinct targets, ordered by their first branch. A group has
/// few distinct targets (Chrome: under 20k for 1.4M calls), so each part
/// records its targets' first positions and parts merge in order.
pub fn first_use_targets(parts: &[Vec<(u64, u64)>]) -> Vec<u64> {
    let locals: Vec<Vec<(u64, usize)>> = parts
        .par_iter()
        .map(|part| {
            let mut seen: FxHashMap<u64, usize> = FxHashMap::default();
            for (offset, &(_, target)) in part.iter().enumerate() {
                seen.entry(target).or_insert(offset);
            }
            seen.into_iter().collect()
        })
        .collect();
    let mut firsts: FxHashMap<u64, (usize, usize)> = FxHashMap::default();
    for (part, local) in locals.into_iter().enumerate() {
        for (target, offset) in local {
            firsts.entry(target).or_insert((part, offset));
        }
    }
    let mut by_first: Vec<((usize, usize), u64)> = firsts
        .into_iter()
        .map(|(target, first)| (first, target))
        .collect();
    by_first.sort_unstable();
    by_first.into_iter().map(|(_, target)| target).collect()
}

/// The union of per-chunk key sets, each smaller set merged into a larger.
/// Thunk groups have few distinct targets among many calls, so merging
/// per-chunk sets is far faster than sorting.
pub fn merge_keys<K: Copy + Eq + std::hash::Hash + Send>(sets: Vec<FxHashSet<K>>) -> FxHashSet<K> {
    sets.into_par_iter()
        .reduce(FxHashSet::default, |left, right| {
            let (mut larger, smaller) = if left.len() < right.len() {
                (right, left)
            } else {
                (left, right)
            };
            larger.extend(smaller);
            larger
        })
}

#[cfg(test)]
mod tests {
    use super::VeneerRoutes;

    #[test]
    fn matches_sequential_insertion() {
        for len in [0usize, 5, 70_000, 200_003] {
            let pairs: Vec<(u64, u64)> = (0..len as u64)
                .map(|i| (0x40_0000 + (i % 150_000) * 4, i))
                .collect();
            let routes = VeneerRoutes::from_pairs(&pairs);
            let mut expected = std::collections::HashMap::new();
            for &(site, veneer) in &pairs {
                expected.insert(site, veneer);
            }
            assert_eq!(routes.len(), expected.len());
            for (&site, &veneer) in &expected {
                assert_eq!(routes.get(site), Some(veneer));
            }
            assert_eq!(routes.get(0x10), None);
        }
    }
}
