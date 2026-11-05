//! Reconcile a GNU empty first LOAD when an explicitly placed section takes its headers.
use bald_elf_types::Arch;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Segment, ehdr_size, phdr_size};
pub(super) struct Headers {
    original: Vec<(usize, usize, u32)>,
    sizes: Vec<u64>,
    extra: u64,
    arch: Arch,
}
impl Headers {
    pub(super) fn new(
        segments: &[Segment],
        outputs: &[OutputSection],
        order: &[OutputSectionId],
        arch: Arch,
        headers_size: u64,
    ) -> Option<Self> {
        let first = segments.first()?;
        if bald_layout_segments::mapped_load_count(std::slice::from_ref(first), outputs, order, false) != 0 {
            return None;
        }
        let loads = bald_layout_segments::mapped_load_count(segments, outputs, order, true) as u64;
        Some(Self {
            original: segments.iter().map(|s| (s.first, s.last, s.flags)).collect(),
            sizes: outputs.iter().map(|s| s.size).collect(),
            extra: (headers_size - ehdr_size(arch)) / phdr_size(arch) - loads,
            arch,
        })
    }
    pub(super) fn settled(&self, loads: usize) -> (u64, u64) {
        let count = self.extra + loads as u64;
        (count, ehdr_size(self.arch) + count * phdr_size(self.arch))
    }
    pub(super) fn restart(&self, outputs: &mut [OutputSection]) -> Vec<Segment> {
        outputs.iter_mut().zip(&self.sizes).for_each(|(output, &size)| output.size = size);
        self.original
            .iter()
            .map(|&(first, last, flags)| Segment {
                first,
                last,
                flags,
                vaddr: 0,
                paddr: 0,
                offset: 0,
                filesz: 0,
                memsz: 0,
                align: 0,
            })
            .collect()
    }
}
#[cfg(test)]
mod tests;
