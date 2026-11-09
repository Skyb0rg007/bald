//! The default script's empty data run, including its DATA_SEGMENT_END replay.
use bald_args_elf::Magic;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, PF_R, PF_W};
use bald_layout_control::SeparateCode;

#[derive(Clone, Copy)]
pub struct Cursor {
    pub arch: Arch,
    pub magic: Magic,
    pub separate: SeparateCode,
    pub page: u64,
    pub common_page: u64,
}
impl Cursor {
    pub fn new(
        arch: Arch,
        magic: Magic,
        control: &bald_layout_control::LayoutControl,
        page: u64,
        common_page: u64,
    ) -> Self {
        Self { arch, magic, separate: control.builtin_separate_code(arch, false), page, common_page }
    }

    /// Empty data and the aligned BSS description retain separate logical
    /// cursors even when --section-start moves the emitted BSS elsewhere.
    pub fn bounds(self, address: u64, previous_flags: u32, bss_alignment: u64) -> (u64, u64) {
        let data = if self.magic == Magic::Normal
            && matches!(self.arch, Arch::X86 | Arch::X86_64)
            && (previous_flags == PF_R || self.separate == SeparateCode::Off && previous_flags != 0)
        {
            // A real read-only description preserves DATA_SEGMENT_ALIGN's
            // skew. Without permission separation the text shares that
            // cursor. With no initialized output there is no skew to keep.
            let page = self.page.max(1);
            align_up(address, page) + (address & (page - 1))
        } else {
            self.at(address, previous_flags)
        };
        (data, align_up(data, bss_alignment.max(1)))
    }

    /// The empty executable description precedes DATA_SEGMENT_ALIGN.
    pub fn text_end(self, address: u64) -> u64 {
        if self.separate == SeparateCode::Off { address } else { self.at(address, PF_R | bald_elf_types::PF_X) }
    }

    pub fn at(self, address: u64, previous_flags: u32) -> u64 {
        let page = self.page.max(1);
        if self.magic == Magic::OMagic {
            return address;
        }
        if matches!(self.arch, Arch::X86 | Arch::X86_64) {
            // GNU's empty x86 data run is replayed at the common-page
            // boundary selected by DATA_SEGMENT_END's page-saving pass.
            let common = self.common_page.max(1).min(page);
            return align_up(address, page) + ((address.wrapping_add(common - 1)) & (page - common));
        }
        // Use the same permission transition as a real data section. NMAGIC
        // also preserves dot's offset when it advances to the data page.
        let separate = if self.magic == Magic::NMagic { SeparateCode::Off } else { self.separate };
        super::next_segment_start(separate, previous_flags, PF_R | PF_W, address, 0, page).map_or(u64::MAX, |v| v.0)
    }
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            arch: Arch::X86_64,
            magic: Magic::Normal,
            separate: SeparateCode::Loadable,
            page: 4096,
            common_page: 4096,
        }
    }
}

/// GNU DATA_SEGMENT_END retries DATA_SEGMENT_ALIGN without skew if it saves a page.
pub fn page_saving_start(
    sections: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    before: u64,
    current: u64,
    page: u64,
) -> u64 {
    let end = |start| {
        order.iter().fold(start, |at, id| {
            let section = &sections[*id];
            if section.flags & bald_elf_types::SHF_TLS != 0 && section.is_nobits() {
                at
            } else {
                align_up(at, section.align.max(1)).saturating_add(section.size)
            }
        })
    };
    let pages = |start| align_up(end(start), page).saturating_sub(start & !(page - 1));
    let candidate = align_up(before, page);
    if pages(candidate) < pages(current) { candidate } else { current }
}
