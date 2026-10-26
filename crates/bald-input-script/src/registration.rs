//! GNU registrations retain raw INPUT names separately from opened paths.
use bald_script_types::Script;
use std::collections::BTreeSet;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Mode {
    pub as_needed: bool,
    pub copy_needed: bool,
    pub whole_archive: bool,
    pub lazy: bool,
    pub link_static: bool,
    pub grouped: bool,
    pub rank: u32,
    pub depth: u32,
}
pub struct Entry {
    pub path: PathBuf,
    pub units: Range<usize>,
}
pub struct Plan {
    pub inputs: Vec<Entry>,
    pub literals: Vec<PathBuf>,
    pub dirs: Arc<[PathBuf]>,
    pub mode: Mode,
    pub at: usize,
}
pub struct Pending {
    pub path: PathBuf,
    pub dirs: Arc<[PathBuf]>,
    pub mode: Mode,
    pub at: usize,
}
/// Registration occurs before opening any selector-supplied files. Resolving
/// only after every parsed script is known lets later INPUT share a literal.
pub fn literals(script: &Script) -> anyhow::Result<Vec<PathBuf>> {
    let mut seen = BTreeSet::new();
    script
        .sections
        .as_ref()
        .into_iter()
        .flat_map(|sections| sections.named_files_bytes())
        .filter(|name| seen.insert(*name))
        .map(|name| bald_script_text::native_path(name).map_err(anyhow::Error::msg))
        .collect()
}
