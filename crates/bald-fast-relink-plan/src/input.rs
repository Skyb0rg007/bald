//! One decoded source identity and its cache repair fields.
use bald_input_name::NoteTime;
use std::borrow::Cow;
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
        NoteTime {
            mtime_ns: self.mtime_ns,
            stamp: self.stamp,
        }
    }
}
