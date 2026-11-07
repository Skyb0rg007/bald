//! Parse-time placement hints for ordinary sections of LLD-mode links
//! without a linker script.
//!
//! Classification's pre-pass otherwise reads every kept section's header
//! and name again, long after parse brought them into cache. A hint records
//! what the pre-pass would decide in one word: the section's output name
//! from a fixed table, whether it is allocated (debug policy then cannot
//! drop it), and the TLS flag its LLD contract compares. Anything unusual
//! (merge strings, link order, notes, arrays, `.eh_frame`, small data,
//! compressed or ARM sections) gets no hint and takes the full path.
use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHF_LINK_ORDER, SHF_MERGE, SHF_TLS, SHT_NOBITS, SHT_PROGBITS};
use bald_input_policy::warnings::Sections;
use bald_layout_bin_names::{DebugOutput, SectionDisposition};

/// Output names a hint can carry. Each placed hinted section's input name
/// maps here under `orphan_output_name`; non-allocated ones keep their own.
pub const NAMES: &[&[u8]] = &[
    b".text",
    b".rodata",
    b".data",
    b".bss",
    b".data.rel.ro",
    b".tdata",
    b".tbss",
    b".gcc_except_table",
    b".ltext",
    b".lrodata",
    b".ldata",
    b".lbss",
    b".bss.rel.ro",
    b".debug_info",
    b".debug_abbrev",
    b".debug_line",
    b".debug_ranges",
    b".debug_aranges",
    b".debug_addr",
    b".debug_rnglists",
    b".debug_loclists",
    b".debug_loc",
    b".debug_frame",
    b".debug_str_offsets",
    b".debug_types",
    b".debug_macro",
    b".debug_names",
    b".debug_gnu_pubnames",
    b".debug_gnu_pubtypes",
    b".debug_pubnames",
    b".debug_pubtypes",
    b".debug_cu_index",
    b".debug_tu_index",
];

const ALLOC: u32 = 1 << 31;
const TLS: u32 = 1 << 30;
const NAME: u32 = 0xff;

/// The hint for an LLD-mode, scriptless, non-relocatable link's section
/// `shdr` named `name` in `object_name`, or zero.
pub fn hint(shdr: &Shdr, name: &[u8], machine: u16, object_name: &str, keep_text_prefix: bool) -> u32 {
    if machine == bald_elf_types::EM_ARM
        || !matches!(shdr.sh_type, SHT_PROGBITS | SHT_NOBITS)
        || shdr.sh_flags & (SHF_MERGE | SHF_LINK_ORDER | SHF_EXCLUDE | bald_elf_types::SHF_COMPRESSED) != 0
        || name.starts_with(b".zdebug")
        || name.get(1) == Some(&b's')
        || name.starts_with(b".gnu.")
        || bald_layout_bin_names::is_eh_frame_section(name)
    {
        return 0;
    }
    let alloc = shdr.sh_flags & SHF_ALLOC != 0;
    let output = bald_layout_bin_names::orphan_output_name(object_name, name, keep_text_prefix, true);
    // A non-allocated section keeps its own name, so the pre-pass can apply
    // the debug policy to the table's copy of it.
    if !alloc && output != name {
        return 0;
    }
    // These codes index NAMES: dispatch by bytes without scanning its 33 names.
    let index = match output {
        b".text" => 0,
        b".rodata" => 1,
        b".data" => 2,
        b".bss" => 3,
        b".data.rel.ro" => 4,
        b".tdata" => 5,
        b".tbss" => 6,
        b".gcc_except_table" => 7,
        b".ltext" => 8,
        b".lrodata" => 9,
        b".ldata" => 10,
        b".lbss" => 11,
        b".bss.rel.ro" => 12,
        b".debug_info" => 13,
        b".debug_abbrev" => 14,
        b".debug_line" => 15,
        b".debug_ranges" => 16,
        b".debug_aranges" => 17,
        b".debug_addr" => 18,
        b".debug_rnglists" => 19,
        b".debug_loclists" => 20,
        b".debug_loc" => 21,
        b".debug_frame" => 22,
        b".debug_str_offsets" => 23,
        b".debug_types" => 24,
        b".debug_macro" => 25,
        b".debug_names" => 26,
        b".debug_gnu_pubnames" => 27,
        b".debug_gnu_pubtypes" => 28,
        b".debug_pubnames" => 29,
        b".debug_pubtypes" => 30,
        b".debug_cu_index" => 31,
        b".debug_tu_index" => 32,
        _ => return 0,
    };
    (1 + index) | if alloc { ALLOC } else { 0 } | if shdr.sh_flags & SHF_TLS != 0 { TLS } else { 0 }
}

/// What a nonzero hint decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hinted {
    /// The output name; also the input name of a non-allocated section.
    pub output: &'static [u8],
    pub alloc: bool,
    /// The TLS flag `bald_elf_section_contracts` compares.
    pub tls: u64,
}

impl Hinted {
    pub fn of(hint: u32) -> Option<Self> {
        let index = (hint & NAME).checked_sub(1)?;
        Some(Self {
            output: NAMES.get(index as usize)?,
            alloc: hint & ALLOC != 0,
            tls: if hint & TLS != 0 { SHF_TLS } else { 0 },
        })
    }

    /// Whether `debug` keeps the section, as `section_disposition_in` would.
    pub fn placed(self, debug: DebugOutput) -> bool {
        if self.alloc {
            return true;
        }
        // No table name is a warning section, so warnings do not matter.
        let header = Shdr { sh_type: SHT_PROGBITS, ..bytemuck::Zeroable::zeroed() };
        matches!(
            bald_layout_bin_names::section_disposition_in(&header, self.output, debug, Sections::Absent),
            SectionDisposition::Placed
        )
    }
}
