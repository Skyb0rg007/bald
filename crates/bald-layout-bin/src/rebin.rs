//! Relaxation's re-binning. RISC-V and LoongArch lay a link out again for
//! every set of code deletions they try, and deletions change nothing but
//! the size of code sections: the merge maps, the relocation scan, the
//! dynamic shape and the unwind tables of the unrelaxed layout all stand.
//! So each pass bins the code again, without the name classification or
//! any merge work, and grafts its placements into a copy of the unrelaxed
//! binning.

use anyhow::Result;

use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_core::{BinOptions, MergePreparation, bin_core};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::MergeWritePlan;
use bald_layout_placement::Deletions;

use crate::BinFinishOptions;

/// Re-bins code for relaxation passes (see the module comment).
pub struct CodeRebin<'a, 'link> {
    storage: &'link LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    files: &'a [FileRef<'link>],
    discarded: &'a [Option<Vec<bool>>],
    options: BinOptions<'a>,
    /// The classification pre-pass, run once and reused by every pass
    /// (packing applies the deletions); `None` below the parallel-binning
    /// cutoff.
    class: std::cell::OnceCell<Option<PreClass<'link>>>,
}

impl<'a, 'link> CodeRebin<'a, 'link> {
    /// `None` unless the serial tail of binning moves no code, so that code
    /// placements are exactly what the parallel core decides: a script, an
    /// ordering option or a zero-to-bss split lays code out against sizes
    /// there, and those links re-bin whole.
    pub fn new(
        storage: &'link LinkStorage,
        cache: bald_input_cache_state::CacheRecorder<'link>,
        files: &'a [FileRef<'link>],
        discarded: &'a [Option<Vec<bool>>],
        options: BinOptions<'a>,
        finish: &BinFinishOptions<'_>,
    ) -> Option<Self> {
        let exact = !options.relocatable
            && options.script.is_none()
            && !options.incremental
            && !options.zero_to_bss
            && finish.symbol_order.is_empty()
            && finish.call_graph_order.is_empty()
            && !(finish.call_graph_profile_sort && files.iter().any(|f| f.has_cg_profile))
            && !finish.balanced_order.enabled()
            && finish.section_order == bald_args_elf::SectionOrder::Input;
        exact.then(|| Self {
            storage,
            cache,
            files,
            discarded,
            options,
            class: std::cell::OnceCell::new(),
        })
    }

    /// `unrelaxed` with its code laid out under `deletions`, carrying the
    /// merge write plan out of `writes` (the plan only travels with the
    /// final layout); `None`, with `writes` untouched, when a placement
    /// disagrees and the caller must bin whole.
    pub fn rebin(
        &self,
        deletions: &Deletions,
        unrelaxed: &Bin<'link>,
        writes: &mut MergeWritePlan<'link>,
    ) -> Result<Option<Bin<'link>>> {
        let class = match self.class.get() {
            Some(class) => class,
            None => {
                let class = bald_layout_bin_classify::classify_all(
                    self.storage,
                    self.files,
                    self.discarded,
                    self.options.debug,
                    self.options.script,
                    self.options.keep_text_section_prefix,
                )?;
                self.class.get_or_init(|| class)
            }
        };
        let core = bin_core(
            self.storage,
            self.cache,
            self.files,
            self.discarded,
            self.options,
            deletions,
            class.clone(),
            Some(MergePreparation::Skip),
        )?;
        let mut bin = unrelaxed.duplicate(self.storage);
        if !bin.graft_code(&core) {
            return Ok(None);
        }
        bin.merge_writes = std::mem::take(writes);
        Ok(Some(bin))
    }
}

/// Detects a relaxation loop that revisits a plan. Brent's cycle detection
/// retains one plan (relaxation passes it plan fingerprints), avoiding a
/// growing history of section maps.
/// Alignment padding can change without changing the number of deletions;
/// neither that count nor a pass limit establishes convergence.
pub struct RelaxationCycle<T> {
    checkpoint: T,
    distance: usize,
    window: usize,
}

impl<T: Clone + Eq> RelaxationCycle<T> {
    pub fn new(checkpoint: T) -> Self {
        Self {
            checkpoint,
            distance: 0,
            window: 1,
        }
    }

    pub fn repeats(&mut self, next: &T) -> bool {
        self.distance += 1;
        if *next == self.checkpoint {
            return true;
        }
        if self.distance == self.window {
            self.checkpoint.clone_from(next);
            self.window = self.window.saturating_mul(2);
            self.distance = 0;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaxation_can_change_equal_sized_plans_beyond_sixteen_passes() {
        let mut cycle = RelaxationCycle::new(vec![(0, 4)]);
        for offset in 1..128 {
            assert!(!cycle.repeats(&vec![(offset, 4)]));
        }
    }

    #[test]
    fn relaxation_detects_cycles_after_a_nonrepeating_prefix() {
        for period in 2..32 {
            let mut cycle = RelaxationCycle::new(0);
            for state in 1..100 {
                assert!(!cycle.repeats(&state));
            }
            assert!((0..256).any(|step| cycle.repeats(&(100 + step % period))));
        }
    }
}
