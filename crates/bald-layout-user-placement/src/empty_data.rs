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
        Self {
            arch,
            magic,
            separate: control.builtin_separate_code(arch, false),
            page,
            common_page,
        }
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
            return align_up(address, page)
                + ((address.wrapping_add(common - 1)) & (page - common));
        }
        // Use the same permission transition as a real data section. NMAGIC
        // also preserves dot's offset when it advances to the data page.
        let separate = if self.magic == Magic::NMagic {
            SeparateCode::Off
        } else {
            self.separate
        };
        super::next_segment_start(separate, previous_flags, PF_R | PF_W, address, 0, page).0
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
