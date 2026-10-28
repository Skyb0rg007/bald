//! State transferred between ELF layout-assignment phases.

use bald_got_types::GotTable;
use bald_script_expr::eval::SymbolSection;
use rustc_hash::FxHashMap;

use bald_elf_abi::Phdr;
use bald_input_types::{GlobalId, InputSectionId, SectionRelocationId};
use bald_layout_merge_types::{
    FragMap, LinkOrderTarget, MergeWritePlan, OutputSection, OutputSectionId,
};
use bald_layout_placement::{Placement, Segment};
use bald_layout_script_types::{EhFrames, MemoryRegionUsage, ScriptWrite, SectionNames};
use bald_layout_types::{
    DynInfo, IfuncSections, IpltTable, LinkWarning, MetadataLayout, OutputRelocationPlan, TlsInfo,
};

pub struct Prepared<'link> {
    pub layout: PreparedLayout<'link>,
    pub symbols: PreparedSymbols,
    pub emit_reloc_secs: Vec<OutputRelocationPlan>,
}

pub struct PreparedLayout<'link> {
    pub sections: PreparedSections<'link>,
    pub metadata: MetadataLayout,
    pub synthetic: PreparedSynthetic,
    pub image: PreparedImage,
    pub script: PreparedScript,
}

impl PreparedLayout<'_> {
    /// Locate an input .eh_frame label in its surviving record, the next record
    /// in input-section order, or the terminator (including crtbeginT's label).
    pub fn eh_frame_label(&self, section: InputSectionId, offset: u64) -> Option<u64> {
        let eh_sec = self.synthetic.eh_sec?;
        let eh = &self.synthetic.eh;
        // Every AArch64 and ARM object labels its .eh_frame with a `$d`
        // mapping symbol, so a scan per label is quadratic in a large link.
        let at = eh
            .frags
            .partition_point(|f| (f.section, u64::from(f.in_off)) < (section, offset));
        // Exact record starts retain the existing lookup. An interior label
        // belongs to the preceding record, not to the next record's header.
        if offset != 0
            && let Some(previous) = at.checked_sub(1).map(|index| &eh.frags[index])
            && previous.section == section
            && offset - u64::from(previous.in_off) < u64::from(previous.len)
        {
            return Some(
                self.sections.outsecs[eh_sec].addr + eh.base + previous.out_off + offset
                    - u64::from(previous.in_off),
            );
        }
        let out_off = eh
            .frags
            .get(at)
            .map_or(eh.size.saturating_sub(4), |f| f.out_off);
        Some(self.sections.outsecs[eh_sec].addr + eh.base + out_off)
    }
}

pub struct PreparedSections<'link> {
    pub common_sec: Option<OutputSectionId>,
    pub outsecs: Vec<OutputSection>,
    pub placements: Vec<&'link mut [Placement]>,
    pub merge: Vec<FragMap<'link>>,
    pub merge_inputs: Vec<InputSectionId>,
    pub merge_writes: MergeWritePlan<'link>,
    pub many_merge_frags: bool,
    pub link_order_targets: Vec<LinkOrderTarget>,
    pub link_warnings: Vec<LinkWarning<'link>>,
    pub order: Vec<OutputSectionId>,
    /// `SectionLayout::linker_contents`.
    pub linker_contents: Vec<(OutputSectionId, u64, u64)>,
}

pub struct PreparedSynthetic {
    pub got: GotTable,
    pub iplt: IpltTable,
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    pub auth_data_sites: Option<Box<bald_layout_types::AuthDataSites>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub ifunc_sections: Option<IfuncSections>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub interp_phdr: Option<OutputSectionId>,
    pub got_sec: Option<OutputSectionId>,
    pub got_addr: u64,
    pub got_base: u64,
    pub iplt_addr: u64,
    pub igot_addr: u64,
    pub tls: Option<TlsInfo>,
    pub tp_addr: u64,
}

pub struct PreparedImage {
    pub base: u64,
    pub page: u64,
    pub note_groups: Vec<(usize, usize, u64)>,
    pub one_segment: bool,
    /// The image has a PT_PHDR when a LOAD maps its headers.
    pub phdr: bool,
    pub phnum: u64,
    pub spare_program_headers: u64,
    pub segments: Vec<Segment>,
    pub file_data_end: u64,
    pub relro_addr: u64,
    pub relro_offset: u64,
    pub relro_size: u64,
    pub stack_exec: bool,
    pub filler: Option<u8>,
    pub incremental: bool,
}

#[derive(Default)]
pub struct PreparedScript {
    pub type_choices: Option<Box<bald_script_type_choices::Choices>>,
    pub script_writes: Vec<ScriptWrite>,
    pub script_phdrs: Option<Vec<Phdr>>,
    pub script_regions: Vec<MemoryRegionUsage>,
    pub assertion_failure: Option<Vec<u8>>,
}

pub struct PreparedSymbols {
    pub by_name: SectionNames,
    pub common_offsets: Vec<(GlobalId, u64)>,
    pub common_sec: Option<OutputSectionId>,
    pub tls_common_sec: Option<OutputSectionId>,
    pub block_bases: bald_layout_script_types::BlockBases,
    pub vaddr: u64,
    pub script_syms: FxHashMap<Vec<u8>, u64>,
    /// The section ld gives each script symbol; a name missing here (a
    /// layout without a script walk) is placed by its value.
    pub script_sym_sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub rela_iplt_bounds: (u64, u64),
}
impl PreparedSymbols {
    /// Whether `name` is a `__start_`/`__stop_` marker for a section that no
    /// output section is named after (a script put it in another) and no
    /// script assignment defines: ld and lld leave a strong one undefined.
    pub fn unplaced_start_stop(&self, name: &[u8]) -> bool {
        let section = (name.strip_prefix(b"__start_")).or_else(|| name.strip_prefix(b"__stop_"));
        section.is_some_and(|section| !self.by_name.contains_key(section))
            && !self.script_syms.contains_key(name)
    }
}
