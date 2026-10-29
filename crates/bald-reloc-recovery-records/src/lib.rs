//! Exact source sites whose invalid direct binding the user chose to retain.
#![forbid(unsafe_code)]
use bald_input_types::{GlobalId, InputSectionId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirectSite {
    pub section: InputSectionId,
    pub relocation: usize,
    pub global: GlobalId,
}

#[derive(Clone, Debug, Hash)]
pub struct DirectSites {
    rows: Vec<DirectSite>,
}
impl DirectSites {
    pub fn new(mut rows: Vec<DirectSite>) -> Self {
        rows.sort_unstable_by_key(|site| (site.section, site.relocation));
        rows.dedup_by_key(|site| (site.section, site.relocation));
        Self { rows }
    }
    pub fn rows(&self) -> &[DirectSite] {
        &self.rows
    }
    pub fn retain(&mut self, keep: impl FnMut(&DirectSite) -> bool) {
        self.rows.retain(keep);
    }
    pub fn section(&self, section: InputSectionId) -> &[DirectSite] {
        let from = self.rows.partition_point(|site| site.section < section);
        let end = self.rows.partition_point(|site| site.section <= section);
        &self.rows[from..end]
    }
    pub fn contains(&self, section: InputSectionId, relocation: usize) -> bool {
        self.section(section)
            .binary_search_by_key(&relocation, |site| site.relocation)
            .is_ok()
    }
}
