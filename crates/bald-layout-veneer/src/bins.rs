//! Branch sites bucketed by output section and address, so that each thunk
//! group scans only the calls of its own batch rather than every call.

use crate::Call;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use rayon::prelude::*;

const SHIFT: u32 = 20;

pub(crate) struct Bins {
    /// Each planned output section's first bin and bin count.
    runs: Vec<(usize, usize)>,
    /// Rank of each output section in `runs`.
    ranks: Vec<u32>,
    /// `order[bounds[b]..bounds[b + 1]]` are bin `b`'s calls in call order.
    bounds: Vec<usize>,
    order: Vec<u32>,
}

impl Bins {
    pub(crate) fn new(
        calls: &[Call],
        outputs: &[OutputSectionId],
        outsecs: &[OutputSection],
    ) -> Self {
        let mut ranks = vec![u32::MAX; outsecs.len()];
        let mut runs = Vec::with_capacity(outputs.len());
        let mut bins = 0usize;
        for (rank, output) in outputs.iter().enumerate() {
            ranks[output.index()] = rank as u32;
            let count = (outsecs[output.index()].size >> SHIFT) as usize + 1;
            runs.push((bins, count));
            bins += count;
        }
        let bin = |call: &Call| {
            let (first, count) = runs[ranks[call.out_sec.index()] as usize];
            let offset = call.site.wrapping_sub(outsecs[call.out_sec.index()].addr);
            first + ((offset >> SHIFT) as usize).min(count - 1)
        };
        let chunk = calls
            .len()
            .div_ceil(rayon::current_num_threads())
            .max(1 << 16);
        let histograms: Vec<Vec<usize>> = calls
            .par_chunks(chunk)
            .map(|part| {
                let mut histogram = vec![0usize; bins];
                for call in part {
                    histogram[bin(call)] += 1;
                }
                histogram
            })
            .collect();
        let mut bounds = Vec::with_capacity(bins + 1);
        let mut cursors = vec![vec![0usize; bins]; histograms.len()];
        let mut at = 0usize;
        for b in 0..bins {
            bounds.push(at);
            for (cursor, histogram) in cursors.iter_mut().zip(&histograms) {
                cursor[b] = at;
                at += histogram[b];
            }
        }
        bounds.push(at);
        let mut order: Vec<u32> = Vec::with_capacity(calls.len());
        let out =
            bald_parallel_write::SharedInit::new(&mut order.spare_capacity_mut()[..calls.len()]);
        calls
            .par_chunks(chunk)
            .zip(cursors)
            .enumerate()
            .for_each(|(part, (calls, mut cursor))| {
                for (offset, call) in calls.iter().enumerate() {
                    let slot = &mut cursor[bin(call)];
                    // SAFETY: each chunk owns its cursor ranges, which
                    // partition `order`.
                    unsafe { out.write(*slot, (part * chunk + offset) as u32) };
                    *slot += 1;
                }
            });
        // SAFETY: the cursor ranges cover every slot, each written once.
        unsafe { order.set_len(calls.len()) };
        Self {
            runs,
            ranks,
            bounds,
            order,
        }
    }

    fn bin(&self, output: OutputSectionId, offset: u64) -> usize {
        let (first, count) = self.runs[self.ranks[output.index()] as usize];
        first + ((offset >> SHIFT) as usize).min(count - 1)
    }

    /// Calls whose bins overlap offsets `lower..upper` of `output`.
    pub(crate) fn between(&self, output: OutputSectionId, lower: u64, upper: u64) -> &[u32] {
        let start = self.bounds[self.bin(output, lower)];
        let end = self.bounds[self.bin(output, upper.saturating_sub(1).max(lower)) + 1];
        &self.order[start..end]
    }

    /// Bins of `output` from the one holding `lower` onwards, in address order.
    pub(crate) fn from(
        &self,
        output: OutputSectionId,
        lower: u64,
    ) -> impl Iterator<Item = &[u32]> + '_ {
        let (first, count) = self.runs[self.ranks[output.index()] as usize];
        (self.bin(output, lower)..first + count)
            .map(|b| &self.order[self.bounds[b]..self.bounds[b + 1]])
    }
}
