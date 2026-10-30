//! GNU packs RELRO backwards, then replays the script and can roll back.
use bald_elf_types::{SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::RelroBounds;
use bald_script_relro_types::RelroAdjustment;

struct Attempt {
    original: u64,
    start: u64,
    end: u64,
    offset: u64,
}
#[derive(Default)]
pub struct Adjuster {
    attempt: Option<Attempt>,
}
impl Adjuster {
    pub fn next(
        &mut self,
        bounds: Option<RelroBounds>,
        sections: &[OutputSection],
        order: &[OutputSectionId],
    ) -> Option<RelroAdjustment> {
        let bounds = bounds?;
        // DATA_SEGMENT_ALIGN declines the old override if its incoming dot
        // changed (for example through SIZEOF_HEADERS). Measure that base anew.
        if self
            .attempt
            .as_ref()
            .is_some_and(|attempt| bounds.start != attempt.start)
        {
            self.attempt = None;
        }
        let offset = bounds.content_end.checked_sub(bounds.prefix_end)?;
        if let Some(attempt) = &self.attempt
            && attempt.offset != offset
        {
            // A forward SIZEOF(.got.plt) can settle from zero to a nonzero
            // RELRO offset. Replay the original base before packing again.
            let original = attempt.original;
            self.attempt = None;
            return Some(RelroAdjustment::Start(original, original));
        }
        if let Some(attempt) = &mut self.attempt {
            // Explicit dot/address assignments can consume the padding removed
            // by packing. GNU reverts to the original base when that happens.
            if bounds.content_end > attempt.end {
                attempt.start = attempt.original;
            }
            return Some(RelroAdjustment::Start(attempt.original, attempt.start));
        }
        if !order.iter().map(|id| &sections[id.index()]).any(|section| {
            section.flags & SHF_ALLOC != 0
                && section.size != 0
                && (bounds.start..bounds.prefix_end).contains(&section.addr)
        }) {
            self.attempt = None;
            return Some(RelroAdjustment::Empty);
        }
        let mut start = bounds
            .region_end
            .checked_sub(bounds.content_end.checked_sub(bounds.prefix_end)?)?;
        for section in order.iter().rev().map(|id| &sections[id.index()]) {
            if section.flags & SHF_ALLOC == 0
                || section.size == 0
                || !(bounds.start..bounds.prefix_end).contains(&section.addr)
            {
                continue;
            }
            let size = if section.flags & SHF_TLS != 0 && section.is_nobits() {
                0
            } else {
                section.size
            };
            start = start.checked_sub(size)? & !(section.align.max(1) - 1);
        }
        if start < bounds.start {
            return None;
        }
        self.attempt = Some(Attempt {
            original: bounds.start,
            start,
            end: bounds.region_end,
            offset,
        });
        Some(RelroAdjustment::Start(bounds.start, start))
    }
}
