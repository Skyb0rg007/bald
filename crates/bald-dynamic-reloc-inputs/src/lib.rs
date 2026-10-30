//! Script-owned dynamic relocation input identities and counts.
#![forbid(unsafe_code)]
use bald_input_types::InputSectionId;
use bald_layout_merge_types::OutputSectionId;
#[derive(Clone, Debug)]
pub struct Group {
    pub table: InputSectionId,
    pub target: InputSectionId,
    pub output: Option<OutputSectionId>,
    pub present: bool,
    pub relative: u64,
    pub symbolic: u64,
}
impl Group {
    pub fn count(&self) -> u64 {
        self.relative + self.symbolic
    }
}

use bald_elf_abi::Rela;
use rustc_hash::FxHashMap;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
/// Record keys are exact, including type, dynamic symbol and addend. Repeated
/// identical records are interchangeable; retain one ownership token per row.
pub struct Route<'a> {
    groups: &'a [Group],
    source: FxHashMap<InputSectionId, usize>,
    pending: Mutex<FxHashMap<(u64, u64, i64), Vec<usize>>>,
    cursors: Vec<(AtomicU64, AtomicU64, Option<u64>)>,
    stride: u64,
    relative_type: u32,
    pooled: bool,
}
impl<'a> Route<'a> {
    pub fn new(
        groups: &'a [Group],
        stride: u64,
        relative_type: u32,
        pooled: bool,
        mut base: impl FnMut(&Group) -> Option<u64>,
    ) -> Self {
        Self {
            groups,
            source: groups
                .iter()
                .enumerate()
                .map(|(i, g)| (g.target, i))
                .collect(),
            pending: Mutex::new(FxHashMap::default()),
            cursors: groups
                .iter()
                .map(|g| (AtomicU64::new(0), AtomicU64::new(0), base(g)))
                .collect(),
            stride,
            relative_type,
            pooled,
        }
    }
    pub fn note(&self, source: InputSectionId, record: Rela) {
        if let Some(&group) = self.source.get(&source) {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry((record.r_offset, record.r_info, record.r_addend))
                .or_default()
                .push(group);
        }
    }
    /// None means pooled; Some(None) is an explicitly discarded input.
    pub fn take(&self, record: Rela) -> Option<Option<u64>> {
        let group = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&(record.r_offset, record.r_info, record.r_addend))
            .and_then(Vec::pop);
        let Some(group) = group else {
            return if self.pooled { None } else { Some(None) };
        };
        let (relative, symbolic, base) = &self.cursors[group];
        let row = if record.rtype() == self.relative_type {
            relative.fetch_add(1, Ordering::Relaxed)
        } else {
            self.groups[group].relative + symbolic.fetch_add(1, Ordering::Relaxed)
        };
        Some(base.map(|base| base + row * self.stride))
    }
    pub fn finish(&self) -> anyhow::Result<()> {
        for (g, (relative, symbolic, _)) in self.groups.iter().zip(&self.cursors) {
            anyhow::ensure!(
                relative.load(Ordering::Relaxed) == g.relative
                    && symbolic.load(Ordering::Relaxed) == g.symbolic,
                "internal error: scripted dynamic relocation input count mismatch"
            );
        }
        Ok(())
    }
}
