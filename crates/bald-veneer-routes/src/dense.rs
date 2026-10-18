//! Ranked occupancy with each bitmap group and its rank in one cache line.

use rayon::prelude::*;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(32))]
struct RankRow {
    words: [u64; 3],
    start: u32,
    before: [u8; 3],
}

impl RankRow {
    #[inline]
    fn rank(&self, slot: usize, bit: u64) -> u32 {
        self.start + u32::from(self.before[slot]) + (self.words[slot] & (bit - 1)).count_ones()
    }
}

#[derive(Clone, Debug)]
pub(super) struct DenseRoutes {
    base: u64,
    rows: Vec<RankRow>,
    targets: Vec<u64>,
}

impl DenseRoutes {
    pub(super) fn from_parts<P: AsRef<[(u64, u64)]> + Sync>(parts: &[P]) -> Option<Self> {
        let len: usize = parts.iter().map(|part| part.as_ref().len()).sum();
        if len < super::PARALLEL_MIN || u32::try_from(len).is_err() {
            return None;
        }
        let chunks: Vec<&[(u64, u64)]> = parts
            .iter()
            .flat_map(|part| part.as_ref().chunks(super::PARALLEL_MIN))
            .collect();
        let (low, high, unaligned) = chunks
            .par_iter()
            .map(|chunk| {
                chunk
                    .iter()
                    .fold((u64::MAX, 0, false), |(low, high, bad), &(site, _)| {
                        (low.min(site), high.max(site), bad || site & 3 != 0)
                    })
            })
            .reduce(
                || (u64::MAX, 0, false),
                |a, b| (a.0.min(b.0), a.1.max(b.1), a.2 || b.2),
            );
        if unaligned {
            return None;
        }
        let base = low & !255;
        let word_len =
            usize::try_from(high.checked_sub(base)?.checked_div(256)?.checked_add(1)?).ok()?;
        // Three bitmaps and their prefix occupy one aligned 32-byte row.
        // Keep the original density bound: metadata stays below six bytes
        // per supplied pair, without allocation proportional to sparse VMAs.
        if word_len > len / 2 {
            return None;
        }
        let row_len = word_len.div_ceil(3);
        let desired_blocks = rayon::current_num_threads().saturating_mul(4).clamp(1, 64);
        let span = row_len.div_ceil(desired_blocks);
        let blocks = row_len.div_ceil(span);
        // Whole rows have one owner; chunks retain their original order so
        // the final occurrence of a duplicate site supplies its destination.
        let buckets: Vec<Vec<Vec<(u64, u64)>>> = chunks
            .par_iter()
            .map(|chunk| {
                let mut buckets = vec![Vec::new(); blocks];
                for &(site, target) in *chunk {
                    let row = ((site - base) / 768) as usize;
                    buckets[row / span].push((site, target));
                }
                buckets
            })
            .collect();
        let mut rows = vec![RankRow::default(); row_len];
        rows.par_chunks_mut(span)
            .enumerate()
            .for_each(|(block, rows)| {
                for chunk in &buckets {
                    for &(site, _) in &chunk[block] {
                        let index = (site - base) / 4;
                        let word = (index / 64) as usize;
                        rows[word / 3 - block * span].words[word % 3] |= 1 << (index % 64);
                    }
                }
            });
        let counts: Vec<u32> = rows
            .par_chunks_mut(span)
            .map(|rows| {
                let mut total = 0;
                for row in rows {
                    row.start = total;
                    let mut within = 0;
                    for (word, prefix) in row.words.iter().zip(&mut row.before) {
                        // At most two earlier 64-bit words: every relative
                        // prefix is <=128, even when this row has 192 sites.
                        *prefix = within as u8;
                        within += word.count_ones();
                    }
                    total += within;
                }
                total
            })
            .collect();
        let mut total = 0;
        let bases: Vec<u32> = counts
            .iter()
            .map(|&count| {
                let base = total;
                total += count;
                base
            })
            .collect();
        rows.par_chunks_mut(span)
            .zip(&bases)
            .for_each(|(rows, &base)| {
                for row in rows {
                    row.start += base;
                }
            });
        let mut targets = vec![0; total as usize];
        let mut remaining = targets.as_mut_slice();
        let mut slots = Vec::with_capacity(blocks);
        for &count in &counts {
            let (owned, tail) = remaining.split_at_mut(count as usize);
            slots.push(owned);
            remaining = tail;
        }
        slots
            .into_par_iter()
            .enumerate()
            .for_each(|(block, targets)| {
                let rank_base = rows[block * span].start;
                for chunk in &buckets {
                    for &(site, target) in &chunk[block] {
                        let index = (site - base) / 4;
                        let word = (index / 64) as usize;
                        let rank = rows[word / 3].rank(word % 3, 1 << (index % 64));
                        targets[(rank - rank_base) as usize] = target;
                    }
                }
            });
        Some(Self {
            base,
            rows,
            targets,
        })
    }

    #[inline]
    pub(super) fn get(&self, site: u64) -> Option<u64> {
        let offset = site.checked_sub(self.base)?;
        if offset & 3 != 0 {
            return None;
        }
        let word = usize::try_from(offset / 256).ok()?;
        let row = self.rows.get(word / 3)?;
        let slot = word % 3;
        let bit = 1u64 << ((offset / 4) % 64);
        if row.words[slot] & bit == 0 {
            return None;
        }
        Some(self.targets[row.rank(slot, bit) as usize])
    }

    pub(super) fn len(&self) -> usize {
        self.targets.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.rows
            .iter()
            .enumerate()
            .flat_map(move |(row_index, row)| {
                let mut rank = row.start as usize;
                row.words
                    .into_iter()
                    .enumerate()
                    .flat_map(move |(slot, mut bits)| {
                        let mut current = rank;
                        rank += bits.count_ones() as usize;
                        std::iter::from_fn(move || {
                            if bits == 0 {
                                return None;
                            }
                            let bit = bits.trailing_zeros();
                            bits &= bits - 1;
                            let site = self.base
                                + (row_index * 3 + slot) as u64 * 256
                                + u64::from(bit) * 4;
                            let target = self.targets[current];
                            current += 1;
                            Some((site, target))
                        })
                    })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{DenseRoutes, RankRow};

    #[test]
    fn metadata_rows_fit_one_half_cache_line_and_preserve_high_address_holes() {
        assert_eq!(std::mem::size_of::<RankRow>(), 32);
        assert_eq!(std::mem::align_of::<RankRow>(), 32);
        for workers in [1, 4, 16] {
            rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap()
                .install(|| {
                    let highest = u64::MAX - (100_100 * 4 - 1);
                    for base in [0, 4, 256, 512, highest] {
                        let mut pairs: Vec<_> = (0..100_003u64)
                            .filter(|i| i % 7 != 0)
                            .map(|i| (base + i * 4, u64::MAX ^ (i * 12_345)))
                            .collect();
                        for index in [0, 1, 2, 65_534, 65_535, 65_536, pairs.len() - 1] {
                            pairs.push((pairs[index].0, index as u64));
                        }
                        if base == highest {
                            pairs.push((u64::MAX - 3, u64::MAX - 1));
                        }
                        let expected: std::collections::HashMap<_, _> =
                            pairs.iter().copied().collect();
                        let routes = DenseRoutes::from_parts(&[&pairs]).unwrap();
                        assert_eq!(routes.len(), expected.len());
                        assert_eq!(
                            routes.iter().collect::<std::collections::HashMap<_, _>>(),
                            expected
                        );
                        for i in 0..100_100u64 {
                            let site = base + i * 4;
                            assert_eq!(routes.get(site), expected.get(&site).copied());
                            assert_eq!(routes.get(site + 1), None);
                        }
                        if let Some(before) = base.checked_sub(4) {
                            assert_eq!(routes.get(before), None);
                        }
                    }
                });
        }
    }
}
