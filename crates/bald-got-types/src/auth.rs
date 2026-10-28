//! AArch64 PAuth demands live beside, rather than inside, ordinary GOT keys.
use crate::GotTarget;
use bald_input_types::{FileId, SectionRelocationId};
use bald_layout_merge_types::OutputSectionId;
use rustc_hash::{FxHashMap, FxHashSet};
#[derive(Clone, Default)]
pub struct AuthPlan {
    pub absolute: Vec<(FileId, SectionRelocationId)>,
    pub unsigned: FxHashMap<AuthSite, u64>,
    pub addresses: FxHashSet<GotTarget>,
    pub descriptors: FxHashSet<GotTarget>,
    /// The ordinary dynamic table, or a signing table in a static executable.
    pub section: Option<OutputSectionId>,
    pub packed_section: Option<OutputSectionId>,
    pub packing: Option<Box<AuthPacking>>,
}
impl AuthPlan {
    pub fn total_count(&self) -> u64 {
        (self.absolute.len() + self.addresses.len() + self.descriptors.len() - self.unsigned.len())
            as u64
    }
    pub fn count(&self) -> u64 {
        self.total_count()
            - self
                .packing
                .as_ref()
                .map_or(0, |plan| plan.addends.len() as u64)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthSite {
    Absolute(FileId, SectionRelocationId),
    Address(GotTarget),
    Descriptor(GotTarget),
}
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthPacking {
    pub addends: FxHashMap<AuthSite, i64>,
    /// Monotonic reservation; unused entries are no-op bitmap words.
    pub bytes: u64,
}
