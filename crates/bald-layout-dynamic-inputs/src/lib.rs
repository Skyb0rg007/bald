//! Cold GNU script ownership of dynamically generated relocation records.
pub mod diagnostics;
use bald_input_types::InputSectionId;
use bald_layout_merge_types::OutputSectionId;

#[derive(Clone, Debug)]
pub struct Group {
    /// None identifies the linker's generated GOT relocation input.
    pub source: Option<InputSectionId>,
    /// None for a discarded generated relocation input.
    pub section: Option<OutputSectionId>,
    pub count: u64,
    pub relative: u64,
}

#[derive(Clone, Debug)]
pub struct Groups {
    pub pool: OutputSectionId,
    /// Before claims reduced the default pool's reservation and relative prefix.
    pub original_count: u64,
    pub original_relative: u64,
    pub groups: Vec<Group>,
}
impl Groups {
    pub fn pool_count(&self) -> u64 {
        self.original_count - self.groups.iter().map(|group| group.count).sum::<u64>()
    }
}
