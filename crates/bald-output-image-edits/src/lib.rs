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
    /// `-z rewrite-endbr`: see `bald_output_endbr`.
    pub rewrite_endbr: bool,
    /// 32-bit ARM: sort and complete `.ARM.exidx` (see `bald_arm_exidx`).
    pub arm_exidx: bool,
    /// Big-endian ARM: make the BE8 image's code little-endian (see
    /// `bald_arm_be8`).
    pub arm_be8: bool,
}

impl ImageEdits {
    pub fn any(self) -> bool {
        self.rewrite_endbr || self.arm_exidx || self.arm_be8
    }

    /// Whether an edit may change bytes outside executable output sections,
    /// the only ones the streaming build-id digest takes before the copy
    /// finishes. The landing-pad rewrite edits code alone.
    pub fn outside_code(self) -> bool {
        self.arm_exidx || self.arm_be8
    }

    /// What the edits can learn from the inputs and the layout alone, while
    /// the image is being written.
    pub fn prepare<'link>(
        self,
        files: &[FileRef<'link>],
        resolution: &Resolution<'link>,
        layout: &Layout<'link>,
    ) -> Prepared {
        Prepared {
            endbr_kept: if self.rewrite_endbr {
                bald_output_endbr::referenced_in(files, resolution, layout)
            } else {
                Vec::new()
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
    ) -> Result<()> {
        if self.rewrite_endbr {
            let kept = &prepared.endbr_kept;
            bald_output_endbr::rewrite_image(out, files, resolution, layout, kept)?;
        }
        if self.arm_exidx {
            let sections = &layout.sections;
            let big = layout.target.arch.big_endian();
            bald_arm_exidx::finish(out, files, &sections.placements, &sections.outsecs, big)?;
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
    /// The landing pads `-z rewrite-endbr` keeps.
    endbr_kept: Vec<usize>,
}
