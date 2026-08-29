//! State transferred between ELF layout-assignment phases.

use rustc_hash::FxHashMap;

use bald_elf_abi::Phdr;
use bald_input_types::{GlobalId, InputSectionId, SectionRelocationId};
use bald_layout_merge_types::{
    FragMap, LinkOrderTarget, MergeWriteGroup, OutputSection, OutputSectionId,
};
use bald_layout_script_types::{EhFrames, MemoryRegionUsage, ScriptWrite};
use bald_layout_types::{
    DynInfo, GnuProperty, GotTable, IfuncSections, IpltTable, OutputRelocationPlan, Placement,
    Segment, TlsInfo,
};

pub struct Prepared<'link> {
    pub layout: PreparedLayout<'link>,
    pub symbols: PreparedSymbols,
    pub emit_reloc_secs: Vec<OutputRelocationPlan>,
}

pub struct PreparedLayout<'link> {
    pub sections: PreparedSections<'link>,
    pub metadata: PreparedMetadata,
    pub synthetic: PreparedSynthetic,
    pub image: PreparedImage,
    pub script: PreparedScript,
}

pub struct PreparedSections<'link> {
    pub outsecs: Vec<OutputSection>,
    pub placements: Vec<&'link mut [Placement]>,
    pub merge: Vec<FragMap<'link>>,
    pub merge_inputs: Vec<InputSectionId>,
    pub merge_writes: Vec<MergeWriteGroup>,
    pub many_merge_frags: bool,
    pub link_order_targets: Vec<LinkOrderTarget>,
    pub order: Vec<OutputSectionId>,
}

pub struct PreparedMetadata {
    pub gnu_properties: Vec<GnuProperty>,
    pub gnu_property_sec: Option<OutputSectionId>,
    pub riscv_attributes: Option<Vec<u8>>,
    pub riscv_attributes_sec: Option<OutputSectionId>,
    pub build_id_sec: Option<OutputSectionId>,
    pub package_note_sec: Option<OutputSectionId>,
    pub memtag_note_sec: Option<OutputSectionId>,
    pub stack_exec: bool,
}

pub struct PreparedSynthetic {
    pub got: GotTable,
    pub iplt: IpltTable,
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub ifunc_sections: Option<IfuncSections>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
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
    pub note_groups: Vec<(usize, usize)>,
    pub one_segment: bool,
    pub phnum: u64,
    pub spare_program_headers: u64,
    pub segments: Vec<Segment>,
    pub file_data_end: u64,
    pub relro_addr: u64,
    pub relro_offset: u64,
    pub relro_size: u64,
}

pub struct PreparedScript {
    pub script_writes: Vec<ScriptWrite>,
    pub script_phdrs: Option<Vec<Phdr>>,
    pub script_regions: Vec<MemoryRegionUsage>,
}

pub struct PreparedSymbols {
    pub by_name: FxHashMap<Vec<u8>, OutputSectionId>,
    pub common_offsets: Vec<(GlobalId, u64)>,
    pub common_sec: Option<OutputSectionId>,
    pub common_sec_base: Option<(OutputSectionId, u64)>,
    pub vaddr: u64,
    pub script_syms: FxHashMap<Vec<u8>, u64>,
    pub rela_iplt_bounds: (u64, u64),
}
