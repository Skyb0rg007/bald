//! Edits made to the written image after the copy and before the build-id
//! digest: `-z rewrite-endbr`, 32-bit ARM's unwind index, sorted once it is
//! relocated, and a BE8 image's code, turned little-endian. The digest waits
//! for the edited bytes; a link that needs none pays nothing.

use anyhow::Result;

use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

#[derive(Clone, Copy, Default)]
pub struct ImageEdits {
    /// Retain A53 source transformation facts during content emission.
    pub record_a53: bool,
    /// `-z rewrite-endbr`: see `bald_output_endbr`.
    pub rewrite_endbr: bool,
    /// 32-bit ARM: sort and complete `.ARM.exidx` (see `bald_arm_exidx`).
    pub arm_exidx: bool,
    /// Big-endian ARM: make the BE8 image's code little-endian (see
    /// `bald_arm_be8`).
    pub arm_be8: bool,
}

impl ImageEdits {
    /// Compose complete transformation components after content and image
    /// edits finish. The main cache commits exactly one shared state root.
    pub fn record_state(
        self,
        recording: (bald_input_cache_state::CacheRecorder<'_>, Option<&bald_relink_reuse::Session>),
    ) {
        if !(self.record_a53 || self.rewrite_endbr) {
            return;
        }
        let (cache, session) = recording;
        if let Some(session) = session
            && let Some(items) = session.take_state_items()
            && let Some(root) = (if self.rewrite_endbr {
                bald_relink_state_map::initial_local
            } else {
                bald_relink_state_map::initial
            })(session, items)
        {
            cache.record_code_root(root);
        }
    }
    pub fn any(self) -> bool {
        self.rewrite_endbr || self.arm_exidx || self.arm_be8
    }

    /// Whether an edit may change bytes outside executable output sections,
    /// the only ones the streaming build-id digest takes before the copy
    /// finishes, other than those `redigest` names. The landing-pad rewrite
    /// edits code alone.
    pub fn outside_code(self) -> bool {
        self.arm_be8
    }

    /// The file range of `.ARM.exidx`, which the unwind-index edit rewrites
    /// after the streaming digest may have taken it: its chunks digest again.
    /// Every ARM link has the table, and giving up the streaming digest of the
    /// whole image for it cost the digest's full pass after the copy.
    pub fn redigest(self, layout: &Layout<'_>) -> Option<std::ops::Range<usize>> {
        if !self.arm_exidx {
            return None;
        }
        if let Some(exidx) = bald_arm_exidx::segment(&layout.sections.outsecs) {
            return Some(exidx.offset.get() as usize..(exidx.offset + exidx.size).get() as usize);
        }
        // Embedded tables are code chunks too; invalidate only their existing spans.
        layout.script.arm_exidx_spans.iter().fold(None, |range, &(section, at, size)| {
            let start = (layout.sections.outsecs[section].offset + at).get() as usize;
            let end = start + size as usize;
            Some(range.map_or(start..end, |old: std::ops::Range<usize>| old.start.min(start)..old.end.max(end)))
        })
    }

    /// What the edits can learn from the inputs and the layout alone, while
    /// the image is being written.
    pub fn prepare<'link>(
        self,
        files: &[FileRef<'link>],
        resolution: &Resolution<'link>,
        layout: &Layout<'link>,
        record: bool,
    ) -> Prepared {
        Prepared {
            arm_relocation_offsets: std::sync::Mutex::new(Vec::new()),
            endbr_kept: if self.rewrite_endbr {
                bald_output_endbr::referenced_in(files, resolution, layout, record)
            } else {
                bald_output_endbr::References::default()
            },
        }
    }

    /// Edit `out`, the image up to the symbol table.
    pub fn apply<'link>(
        self,
        out: &mut [u8],
        files: &[FileRef<'link>],
        resolution: &Resolution<'link>,
        layout: &Layout<'link>,
        prepared: &Prepared,
        recording: (bald_input_cache_state::CacheRecorder<'_>, Option<&bald_relink_reuse::Session>),
    ) -> Result<()> {
        let (cache, reuse) = recording;
        if self.rewrite_endbr {
            let kept = &prepared.endbr_kept;
            bald_output_endbr::rewrite_image(out, files, resolution, layout, kept, cache, reuse)?;
        }
        if self.arm_exidx {
            let sections = &layout.sections;
            let big = layout.target.arch.big_endian();
            let merge = layout.target.arm.merge_exidx;
            let (placements, outsecs) = (&sections.placements, &sections.outsecs);
            let thunks: Vec<u64> = (layout.relocations.veneers.iter())
                .map(|veneer| veneer.address)
                .chain(layout.relocations.erratum_patches.iter().filter(|patch| !patch.adr).map(|patch| patch.stub))
                .collect();
            let track = layout.relocations.emit_relocs.iter().any(|r| {
                outsecs[r.target].sh_type == 0x7000_0001
                    || layout.script.arm_exidx_spans.iter().any(|span| span.0 == r.target)
            });
            let offsets = bald_arm_exidx::finish(
                out,
                (files, &sections.icf_folded),
                placements,
                outsecs,
                &layout.script.arm_exidx_spans,
                &thunks,
                (big, merge, layout.target.lld),
                track,
            )?;
            *prepared.arm_relocation_offsets.lock().unwrap() = offsets;
        }
        if self.arm_be8 {
            let sections = &layout.sections;
            bald_arm_be8::swap_code(out, files, &sections.placements, &sections.outsecs);
        }
        Ok(())
    }
}

/// See `ImageEdits::prepare`.
pub struct Prepared {
    pub arm_relocation_offsets: std::sync::Mutex<bald_arm_exidx::RelocationOffsets>,
    /// The landing pads `-z rewrite-endbr` keeps.
    endbr_kept: bald_output_endbr::References,
}
