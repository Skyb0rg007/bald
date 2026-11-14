//! Branch sites bucketed by output section and address, so that each thunk
//! group scans only the calls of its own batch rather than every call.

use bald_id::NonMaxU32;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use rayon::prelude::*;

const SHIFT: u32 = 20;
pub const ARM_CONDITIONAL_RANGE: i64 = (1 << 20) - 32;
pub const PPC64_CONDITIONAL_RANGE: i64 = 1 << 15;

/// One branch relocation of a thunk-capable output section.
#[derive(Clone, Copy)]
pub struct Call {
    pub out_sec: OutputSectionId,
    /// Position among all branches in command-line order; planning sets it
    /// for the calls it keeps.
    pub index: u32,
    pub site: u64,
    pub target: u64,
    pub origin: Origin,
}

/// Where an aarch64 branch comes from, so that routing can find it again in
/// another layout without walking every relocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Known {
        shndx: u32,
        /// The relocation's offset in its input section.
        at: u32,
        sym: NonMaxU32,
        addend: i32,
    },
    /// A branch routing must find by walking the relocations.
    Unknown(Unknown),
}

/// What is known of a branch whose relocation routing must find again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unknown {
    Branch,
    /// An AArch64 PLT32 word has a signed 32-bit byte displacement.
    Aarch64Plt32,
    /// An ARM-state branch (BL, BLX or B), which reaches twice as far as a
    /// Thumb one.
    Wide,
    /// A PowerPC64 TOC interworking call needs a thunk at every distance.
    Forced,
    /// A Thumb conditional branch.
    ArmShort,
    /// A PowerPC64 conditional branch has a signed 16-bit displacement.
    Ppc64Short,
}

// The unknown kinds fill the never-`u32::MAX` symbol's niche, as the old
// sentinel symbol did.
const _: [(); 16] = [(); std::mem::size_of::<Origin>()];

impl Origin {
    pub const UNKNOWN: Self = Self::Unknown(Unknown::Branch);
    pub const UNKNOWN_AARCH64_PLT32: Self = Self::Unknown(Unknown::Aarch64Plt32);
    pub const UNKNOWN_WIDE: Self = Self::Unknown(Unknown::Wide);
    pub const UNKNOWN_FORCED: Self = Self::Unknown(Unknown::Forced);
    pub const UNKNOWN_SHORT: Self = Self::Unknown(Unknown::ArmShort);
    pub const UNKNOWN_PPC64_SHORT: Self = Self::Unknown(Unknown::Ppc64Short);

    #[inline]
    pub fn conditional_range(self) -> Option<i64> {
        match self {
            Self::Unknown(Unknown::ArmShort) => Some(ARM_CONDITIONAL_RANGE),
            Self::Unknown(Unknown::Ppc64Short) => Some(PPC64_CONDITIONAL_RANGE),
            Self::Known { .. }
            | Self::Unknown(Unknown::Branch | Unknown::Aarch64Plt32 | Unknown::Wide | Unknown::Forced) => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn known(self) -> bool {
        matches!(self, Self::Known { .. })
    }
}

impl Call {
    /// Whether this branch reaches its target when the link plans thunks
    /// for `range`, as GNU ld and lld check each branch by its own
    /// encoding: an ARM-state one reaches twice as far as a Thumb one. For
    /// the Thumb range less mold's 32 bytes, `(1 << 24) - 32`, a `bl`
    /// reaches `(1 << 25) - 8` bytes back from itself and `(1 << 25) + 4`
    /// ahead.
    #[inline]
    #[must_use]
    pub fn in_reach(&self, range: i64) -> bool {
        self.in_reach_with_wide(range, range)
    }

    /// Legacy Thumb reach limits island spacing, not ARM-state branch reach.
    #[inline]
    pub fn in_reach_with_wide(&self, range: i64, wide_range: i64) -> bool {
        let o = self.origin;
        if o == Origin::UNKNOWN_FORCED {
            return false;
        }
        if o == Origin::UNKNOWN_AARCH64_PLT32 {
            return i32::try_from(i128::from(self.target) - i128::from(self.site)).is_ok();
        }
        let wide = o == Origin::UNKNOWN_WIDE;
        let range = if wide { wide_range } else { o.conditional_range().map_or(range, |short| range.min(short)) };
        let (back, ahead) = if wide { (2 * range + 56, 2 * range + 68) } else { (range, range - 1) };
        let distance = i128::from(self.target) - i128::from(self.site);
        (-i128::from(back)..=i128::from(ahead)).contains(&distance)
    }

    /// Whether this is a conditional Thumb branch (`b<cond>.w`) for whose
    /// own ±1 MiB range the link must plan its thunk groups: one beyond an
    /// eighth short of that range, which islands might push out of it, or
    /// any when `every`. One well inside it never takes a thunk, and lets a
    /// far `bl` use groups `bl`'s 16 MiB apart, as lld does.
    #[inline]
    #[must_use]
    pub fn short_at_risk(&self, every: bool) -> bool {
        self.origin.conditional_range().is_some_and(|range| every || !self.in_reach(range - (range >> 3)))
    }
}

/// Consecutive file ranges of about `size` calls each, given each file's
/// first call index and the total (`bases`). Flattening Chrome's nine
/// million calls cost more than walking them in place.
#[must_use]
pub fn call_chunks(bases: &[usize], size: usize) -> Vec<std::ops::Range<usize>> {
    let files = bases.len().saturating_sub(1);
    let mut chunks = Vec::new();
    let mut start = 0;
    for file in 0..files {
        if bases[file + 1] - bases[start] >= size || file + 1 == files {
            chunks.push(start..file + 1);
            start = file + 1;
        }
    }
    chunks
}

/// One branch in bin order, carried inline so that batch scans need not
/// index a flattened call list.
#[derive(Clone, Copy)]
pub struct Binned {
    pub site: u64,
    pub target: u64,
    pub index: u32,
}

pub struct Bins {
    /// Each planned output section's first bin and bin count.
    runs: Vec<(usize, usize)>,
    /// Rank of each output section in `runs`.
    ranks: Vec<u32>,
    /// `order[bounds[b]..bounds[b + 1]]` are bin `b`'s calls in call order.
    bounds: Vec<usize>,
    order: Vec<Binned>,
}

impl Bins {
    #[must_use]
    /// `by_file` indexes each file's calls within it; `branch_bases[file]`
    /// is the file's first index among all branches.
    pub fn new(
        by_file: &[Vec<Call>],
        branch_bases: &[usize],
        outputs: &[OutputSectionId],
        outsecs: &[OutputSection],
    ) -> Self {
        let mut ranks = vec![u32::MAX; outsecs.len()];
        let mut runs = Vec::with_capacity(outputs.len());
        let mut bins = 0usize;
        for (rank, output) in outputs.iter().enumerate() {
            ranks[output.index()] = rank as u32;
            let count = (outsecs[*output].size >> SHIFT) as usize + 1;
            runs.push((bins, count));
            bins += count;
        }
        let bin = |call: &Call| {
            let (first, count) = runs[ranks[call.out_sec.index()] as usize];
            let offset = call.site.wrapping_sub(outsecs[call.out_sec].addr);
            first + ((offset >> SHIFT) as usize).min(count - 1)
        };
        let mut bases = Vec::with_capacity(by_file.len() + 1);
        let mut total = 0;
        for calls in by_file {
            bases.push(total);
            total += calls.len();
        }
        bases.push(total);
        let size = total.div_ceil(rayon::current_num_threads()).max(1 << 16);
        let chunks = call_chunks(&bases, size);
        let histograms: Vec<Vec<usize>> = chunks
            .par_iter()
            .map(|files| {
                let mut histogram = vec![0usize; bins];
                for call in by_file[files.clone()].iter().flatten() {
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
        let kept = at;
        let mut order: Vec<Binned> = Vec::with_capacity(kept);
        let out = bald_parallel_write::SharedInit::new(&mut order.spare_capacity_mut()[..kept]);
        chunks.par_iter().zip(cursors).for_each(|(files, mut cursor)| {
            let calls = (by_file[files.clone()].iter().zip(&branch_bases[files.clone()]))
                .flat_map(|(calls, &base)| calls.iter().map(move |call| (call, base as u32)));
            for (call, base) in calls {
                let slot = &mut cursor[bin(call)];
                let binned = Binned { site: call.site, target: call.target, index: call.index + base };
                // SAFETY: each chunk owns its cursor ranges, which
                // partition `order`.
                unsafe { out.write(*slot, binned) };
                *slot += 1;
            }
        });
        // SAFETY: the cursor ranges cover every slot, each written once.
        unsafe { order.set_len(kept) };
        Self { runs, ranks, bounds, order }
    }

    fn bin(&self, output: OutputSectionId, offset: u64) -> usize {
        let (first, count) = self.runs[self.ranks[output.index()] as usize];
        first + ((offset >> SHIFT) as usize).min(count - 1)
    }

    /// Calls whose bins overlap offsets `lower..upper` of `output`.
    pub fn between(&self, output: OutputSectionId, lower: u64, upper: u64) -> &[Binned] {
        let start = self.bounds[self.bin(output, lower)];
        let end = self.bounds[self.bin(output, upper.saturating_sub(1).max(lower)) + 1];
        &self.order[start..end]
    }

    /// Bins of `output` from the one holding `lower` onwards, in address order.
    pub fn from(&self, output: OutputSectionId, lower: u64) -> impl Iterator<Item = &[Binned]> + '_ {
        let (first, count) = self.runs[self.ranks[output.index()] as usize];
        (self.bin(output, lower)..first + count).map(|b| &self.order[self.bounds[b]..self.bounds[b + 1]])
    }
}

/// One file's branches as planning walks them.
pub struct FileWalk {
    pub count: usize,
    /// Calls that might leave the range, indexed within the file.
    pub far: Vec<Call>,
    pub out_of_range: bool,
    pub short: bool,
    /// Every far call's origin is known.
    pub exact: bool,
    /// The output sections holding far calls.
    pub outputs: Vec<OutputSectionId>,
}

impl FileWalk {
    #[inline(always)]
    pub fn observe(&mut self, call: Call, range: i64, near_limit: u64, skip_near: bool) {
        self.observe_with_wide(call, range, range, near_limit, skip_near);
    }

    #[inline(always)]
    pub fn observe_with_wide(&mut self, mut call: Call, range: i64, wide_range: i64, near_limit: u64, skip_near: bool) {
        let short = if let Some(reach) = call.origin.conditional_range() {
            let reach = reach.min(range);
            let safe = reach - (reach >> 3);
            if skip_near && call.target.abs_diff(call.site) < safe as u64 {
                self.count += 1;
                return;
            }
            true
        } else {
            false
        };
        self.short |= short;
        let in_reach = call.in_reach_with_wide(range, wide_range);
        self.out_of_range |= !in_reach;
        if short || !in_reach || call.target.abs_diff(call.site) >= near_limit {
            call.index = self.count as u32;
            self.exact &= call.origin.known();
            if self.far.last().is_none_or(|last| last.out_sec != call.out_sec) && !self.outputs.contains(&call.out_sec)
            {
                self.outputs.push(call.out_sec);
            }
            self.far.push(call);
        }
        self.count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{ARM_CONDITIONAL_RANGE, Call, Origin};
    use bald_layout_merge_types::OutputSectionId;

    fn call(origin: Origin, distance: u64) -> Call {
        Call { out_sec: OutputSectionId::from_u32(0), index: 0, site: 0x1_0000, target: 0x1_0000 + distance, origin }
    }

    #[test]
    fn short_branch_at_risk_only_near_or_past_its_range() {
        let range = ARM_CONDITIONAL_RANGE as u64;
        let near = call(Origin::UNKNOWN_SHORT, 0x100);
        assert!(!near.short_at_risk(false));
        assert!(near.short_at_risk(true));
        assert!(call(Origin::UNKNOWN_SHORT, range - 0x100).short_at_risk(false));
        assert!(call(Origin::UNKNOWN_SHORT, 3 << 20).short_at_risk(false));
        assert!(!call(Origin::UNKNOWN_SHORT, 3 << 20).in_reach(1 << 24));
        assert!(!call(Origin::UNKNOWN, 3 << 20).short_at_risk(true));
        assert!(call(Origin::UNKNOWN, 3 << 20).in_reach(1 << 24));
    }
    #[test]
    fn arm_state_reach_does_not_inherit_legacy_thumb_or_conditional_spacing() {
        let range = (1 << 24) - 32;
        let site = 1_u64 << 28;
        for spacing in [(1 << 22) - 32, super::ARM_CONDITIONAL_RANGE] {
            for (delta, want) in
                [(-(1_i64 << 25) + 4, false), (-(1 << 25) + 8, true), ((1 << 25) + 4, true), ((1 << 25) + 8, false)]
            {
                let call = Call { site, target: site.wrapping_add_signed(delta), ..call(Origin::UNKNOWN_WIDE, 0) };
                assert_eq!(call.in_reach_with_wide(spacing, range), want, "{spacing} {delta}");
            }
            assert!(!call(Origin::UNKNOWN, 5 << 20).in_reach_with_wide(spacing, range));
            assert!(call(Origin::UNKNOWN_WIDE, 20 << 20).in_reach_with_wide(spacing, range));
            assert!(!call(Origin::UNKNOWN_FORCED, 0).in_reach_with_wide(spacing, range));
        }
        assert!(!call(Origin::UNKNOWN_WIDE, 20 << 20).in_reach_with_wide(4096, 4096));
        assert_eq!(std::mem::size_of::<Origin>(), 16);
        assert_eq!(std::mem::size_of::<Call>(), 40);
    }
}
