//! One decoded source identity and its cache repair fields.
use bald_input_name::{MetadataIdentity, NoteTime};
use std::borrow::Cow;

/// A cached link's inputs, as a relink proves them.
pub struct InputManifest<'link> {
    pub files: Vec<FileCheck<'link>>,
    /// Paths the link looked for and did not find.
    pub misses: Vec<Cow<'link, str>>,
    /// The warnings the cached link gave that a relink repeats, in order.
    pub warnings: Vec<&'link str>,
    pub rename: Option<crate::CacheRenamePlan>,
    /// The cached link ran an LTO plugin: any changed input means a full link.
    pub null_only: bool,
}
/// One decoded input-note record. All strings borrow the process-lifetime
/// cache mapping or the process-lifetime parsed argument storage.
pub struct FileCheck<'link> {
    pub cache_path: &'link str,
    pub path: &'link str,
    pub disk_path: Cow<'link, str>,
    pub renamed: bool,
    pub size: u64,
    pub mtime_ns: u64,
    pub stamp: u32,
    pub chash: u64,
    pub size_field_off: usize,
    pub mtime_field_off: usize,
    pub chash_field_off: usize,
    pub path_field_off: usize,
}

impl FileCheck<'_> {
    pub fn time(&self) -> NoteTime {
        NoteTime { mtime_ns: self.mtime_ns, stamp: self.stamp }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CandidateKind {
    SameSize,
    SizeChanged,
}

/// A stat-swept input awaiting its content proof; never an accepted patch.
pub struct Candidate<'a, 'link> {
    pub check: &'a FileCheck<'link>,
    pub kind: CandidateKind,
    /// Swept identity for proving later file-handle reads.
    pub observed: Option<MetadataIdentity>,
}
