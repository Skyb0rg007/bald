//! lld's RELRO run for a script layout: the PT_GNU_RELRO spans the RELRO
//! sections and nothing more — without `DATA_SEGMENT_RELRO_END` lld pads no
//! page there, so the loader, rounding the end down, never protects a page
//! that holds other data; with it, its `.relro_padding` (a RELRO section)
//! carries the region to the page `.` was moved to — and the first section
//! past them starts a LOAD (lld's `relroEnd` in `createPhdrs`).

use bald_elf_types::{SHF_TLS, SHF_WRITE, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY};
use bald_layout_builtin_segments::in_relro_for;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::RelroBounds;

/// lld's `isRelroSection` for an output section of the image.
pub fn lld_relro(o: &OutputSection, now: bool, got: bool) -> bool {
    o.flags & SHF_WRITE != 0
        && (got
            || in_relro_for(o, now, true)
            || matches!(o.sh_type, SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY)
            || matches!(o.name.as_ref(), b".ctors" | b".dtors" | b".jcr" | b".eh_frame"))
}

/// The RELRO sections seen so far, in the order the segments take them.
#[derive(Default)]
pub struct Run {
    span: Option<RelroBounds>,
    ended: bool,
}

impl Run {
    /// Note the next allocated section; true when it is the first past the
    /// RELRO sections. lld skips `.tbss` (no LOAD holds it). RELRO sections
    /// after that get a PT_GNU_RELRO each from lld 23, of which the loader
    /// honours one; bald protects the first run alone.
    pub fn step(&mut self, o: &OutputSection, now: bool, got: bool) -> bool {
        if o.flags & SHF_TLS != 0 && o.is_nobits() || self.ended {
            return false;
        }
        if !lld_relro(o, now, got) {
            self.ended = self.span.is_some();
            return self.ended;
        }
        let end = o.addr.saturating_add(o.size);
        let span = self.span.get_or_insert(RelroBounds {
            start: o.addr,
            content_end: end,
            prefix_end: end,
            region_end: end,
            align: 1,
        });
        (span.content_end, span.prefix_end, span.region_end) = (end, end, end);
        span.align = span.align.max(o.align);
        false
    }

    /// lld's `.relro_padding` from `from` to the page end `to`, placed after
    /// the RELRO sections: it carries a run in progress to the page.
    pub fn pad(&mut self, from: u64, to: u64) {
        if !self.ended
            && let Some(span) = self.span.as_mut().filter(|span| span.content_end <= from)
        {
            (span.content_end, span.prefix_end, span.region_end) = (to, to, to);
        }
    }

    /// The PT_GNU_RELRO region: from the first RELRO section to the end of
    /// the last.
    pub fn bounds(self) -> Option<RelroBounds> {
        self.span
    }
}

/// The GOT retains its producer identity when a script renames its host.
pub fn got_host(outputs: &[OutputSection], script: &bald_script_sections::Sections) -> Option<usize> {
    outputs
        .iter()
        .enumerate()
        .find(|(_, o)| o.name.as_ref() == b".got" && o.backend_metadata.produced() && o.size != 0)
        .map(|(index, o)| {
            o.combined_host()
                .map(|id| id.index())
                .or_else(|| {
                    let bald_script_sections::Place::Into { name, .. } = script.claim_linker_made(b".got")? else {
                        return None;
                    };
                    outputs.iter().position(|host| host.name.as_ref() == name && host.script_index().is_some())
                })
                .unwrap_or(index)
        })
}
