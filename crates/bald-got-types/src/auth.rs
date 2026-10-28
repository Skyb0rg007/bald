//! AArch64 PAuth demands live beside, rather than inside, ordinary GOT keys.
use crate::GotTarget;
use bald_input_types::{FileId, SectionRelocationId};
use bald_layout_merge_types::OutputSectionId;
use rustc_hash::FxHashSet;
#[derive(Clone, Default)]
pub struct AuthPlan {
    pub absolute: Vec<(FileId, SectionRelocationId)>,
    pub addresses: FxHashSet<GotTarget>,
    pub descriptors: FxHashSet<GotTarget>,
    /// The ordinary dynamic table, or a signing table in a static executable.
    pub section: Option<OutputSectionId>,
}
impl AuthPlan {
    pub fn count(&self) -> u64 {
        (self.absolute.len() + self.addresses.len() + self.descriptors.len()) as u64
    }
}
