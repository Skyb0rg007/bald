//! Rebuilt unwind fragments and optional cold conversion plans.
use bald_input_types::InputSectionId;
bald_id::define_u32_id! {
    /// Index of one rebuilt CIE/FDE record in `EhFrames::frags`.
    pub struct EhFrameFragmentId;
}
/// One parsed .eh_frame record (CIE or FDE) placed in the rebuilt section.
#[derive(Clone)]
pub struct Frag {
    pub section: InputSectionId,
    /// Offset of this record within the input section.
    pub in_off: u32,
    /// Record length including the 4-byte length field.
    pub len: u32,
    /// Assigned offset within the output .eh_frame section.
    pub out_off: u64,
    pub kind: FragKind,
}

#[derive(Clone, Copy)]
pub enum FragKind {
    Cie,
    Fde {
        /// Index into `EhFrames::frags` of the (deduplicated) owning CIE.
        cie: EhFrameFragmentId,
        /// pc_begin pointer encoding, from the CIE's 'R' augmentation.
        pc_enc: u8,
    },
}

#[derive(Clone, Default)]
pub struct EhFrames {
    /// Ordered by input section, then input offset.
    pub frags: Vec<Frag>,
    /// Total output .eh_frame size (including the 4-byte terminator).
    pub size: u64,
    pub fde_count: usize,
    pub header_count: Option<usize>,
    pub header_check: bool,
    pub plt_unwind: Option<Box<bald_plt_unwind::Plan>>,
    pub rewrites: Option<Box<bald_eh_frame_rewrite::Plan>>,
    /// Output base after a script prefix (e.g. `KEEP(*(.foo))`), else zero.
    pub base: u64,
    /// Input sections with unsorted relocations, sorted by identity.
    pub unsorted: Vec<InputSectionId>,
    /// `.eh_frame_hdr` uses sdata8 pointers: one is out of sdata4's reach.
    pub wide_hdr: bool,
    pub omit_hdr: bool,
}

impl EhFrames {
    /// Clone per-link plans around fragments already copied in parallel.
    pub fn with_fragments(&self, frags: Vec<Frag>) -> Self {
        Self {
            frags,
            plt_unwind: self.plt_unwind.clone(),
            size: self.size,
            fde_count: self.fde_count,
            header_count: self.header_count,
            header_check: self.header_check,
            rewrites: self.rewrites.clone(),
            base: self.base,
            unsorted: self.unsorted.clone(),
            wide_hdr: self.wide_hdr,
            omit_hdr: self.omit_hdr,
        }
    }

    pub fn rewritten_field(&self, section: InputSectionId, offset: u64) -> bool {
        let Some(plan) = self.rewrites.as_ref() else {
            return false;
        };
        let end = self
            .frags
            .partition_point(|f| (f.section, u64::from(f.in_off)) <= (section, offset));
        end.checked_sub(1)
            .and_then(|index| self.frags.get(index))
            .is_some_and(|frag| {
                frag.section == section
                    && plan.record(frag.out_off).is_some_and(|record| {
                        record.relative((offset - u64::from(frag.in_off)) as usize)
                    })
            })
    }
    pub fn output_len(&self, frag: &Frag) -> u64 {
        self.rewrites
            .as_ref()
            .and_then(|p| p.record(frag.out_off))
            .map_or(u64::from(frag.len), |r| r.bytes.len() as u64)
    }
    pub fn relocation_offset(
        &self,
        section: bald_input_types::InputSectionId,
        offset: u64,
    ) -> Option<u64> {
        let end = self
            .frags
            .partition_point(|f| (f.section, u64::from(f.in_off)) <= (section, offset));
        let f = self.frags.get(end.checked_sub(1)?)?;
        (f.section == section && offset - u64::from(f.in_off) < u64::from(f.len)).then(|| {
            let offset = offset - u64::from(f.in_off);
            self.base
                + f.out_off
                + self
                    .rewrites
                    .as_ref()
                    .and_then(|p| p.record(f.out_off))
                    .map_or(offset, |r| r.offset(offset as usize) as u64)
        })
    }
}
