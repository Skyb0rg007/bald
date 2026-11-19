//! Layout state that address assignment retries reuse: the binning and
//! dynamic shape decided before addresses, and its retention across
//! thunk and erratum passes.

use bald_input_storage::LinkStorage;
use bald_layout_types::Layout;

/// Everything layout decides before addresses: binning, the relocation
/// scan's dynamic shape and the rebuilt `.eh_frame`. aarch64 thunk islands
/// only shift executable placements, so retries can reuse this state.
pub struct Prepared<'link> {
    pub bin: bald_layout_bin_types::Bin<'link>,
    pub shape: bald_layout_dyn::DynShape,
    pub jump_sites: Vec<Vec<bald_input_types::SectionRelocationId>>,
}

impl<'link> Prepared<'link> {
    /// Whether settling may relayout for an `.eh_frame_hdr` row count alone,
    /// so a copy of this state is worth keeping. LLD's row-per-FDE table fits
    /// any settled count: its copy would never be replayed.
    pub fn may_recount(&self, lld: bool) -> bool {
        let eh = &self.shape.eh;
        let unique = eh.table == bald_eh_frame_policy::Table::Unique;
        eh.table != bald_eh_frame_policy::Table::Omit
            && !(unique && lld)
            && (unique || eh.header_proof.as_ref().is_some_and(|proof| proof.exact || !proof.spans.is_empty()))
    }
    /// Retry a complete bin without consuming its SHF_MERGE write plan.
    pub fn replayable_copy(&self, storage: &'link LinkStorage) -> Self {
        let mut copy = self.duplicate(storage);
        copy.bin.merge_writes = self.bin.merge_writes.par_clone();
        copy
    }
    pub fn duplicate(&self, storage: &'link LinkStorage) -> Self {
        Self { bin: self.bin.duplicate(storage), shape: self.shape.duplicate(), jump_sites: self.jump_sites.clone() }
    }
}

/// Binning and shape kept for aarch64 retries.
pub struct Retained<'link> {
    pub prepared: Option<Prepared<'link>>,
    /// Erratum passes may need it again: hand out copies.
    pub keep: bool,
}

impl<'link> Retained<'link> {
    /// The state for the build replacing `replaced`, if still retained.
    /// Copies carry no merge write plan, so the replaced layout's moves in:
    /// copying every placement again for the rare shrink retry of a thunked
    /// link cost more than preparing that retry from scratch.
    pub fn take(&mut self, replaced: &mut Layout<'link>, storage: &'link LinkStorage) -> Option<Prepared<'link>> {
        let mut prepared = match self.keep {
            true => self.prepared.as_ref()?.duplicate(storage),
            false => self.prepared.take()?,
        };
        prepared.bin.merge_writes = std::mem::take(&mut replaced.sections.merge_writes);
        Some(prepared)
    }
}
