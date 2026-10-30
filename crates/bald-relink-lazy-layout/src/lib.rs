//! Bounded cold-link data placements with a structural generation fingerprint.
use bald_input_cache_types::SectionCopyRecord;
use std::sync::{Mutex, OnceLock};
pub mod codec;
pub mod shape;

pub struct Pending<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
    pub jobs: Vec<SectionCopyRecord>,
}
pub struct Captured<'a> {
    pub path: &'a str,
    pub source: &'a [u8],
    pub hash: u64,
    pub jobs: Vec<SectionCopyRecord>,
}
#[derive(Default)]
pub struct Capture<'a> {
    pending: OnceLock<Mutex<Vec<Captured<'a>>>>,
}
impl<'a> Capture<'a> {
    /// Called before the caller is released. Teardown must never fingerprint
    /// a file-backed input that a subsequent build can already be rewriting.
    pub fn record(&self, input: Pending<'a>) {
        if input.data.len() > 4 << 20 || input.jobs.len() > 256 {
            return;
        }
        let mut records = self.pending.get_or_init(Default::default).lock().unwrap();
        if records.len() >= 65536 {
            return;
        }
        let Some(hash) = shape::fingerprint(input.data, &input.jobs) else {
            return;
        };
        records.push(Captured {
            path: input.path,
            source: input.data,
            hash,
            jobs: input.jobs,
        });
    }
    pub fn take(&self) -> Vec<Captured<'a>> {
        self.pending.get().map_or_else(Vec::new, |p| {
            let mut records = p.lock().unwrap();
            std::mem::take(&mut *records)
        })
    }
}
