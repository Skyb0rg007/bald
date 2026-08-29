//! Shared output-copy and relocation-application job descriptions.

use bald_elf::Arch;
use bald_input_types::{GlobalId, InputSectionId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_types::{
    Deletions, GlobalSet, GotTable, Layout, PLT_ENTRY_SIZE, Placement, PltSlotId,
};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
pub struct Job {
    pub section: InputSectionId,
    /// Absolute file offset in the output.
    pub out_off: u64,
    pub size: u64,
    /// Virtual address of this input section's placement.
    pub addr: u64,
}

const _: [(); 32] = [(); std::mem::size_of::<Job>()];

/// One contiguous run of copy jobs targeting the same output section.
#[derive(Clone, Copy)]
pub struct JobSpan {
    pub output_section: OutputSectionId,
    pub start: u32,
    pub len: u32,
}

const _: [(); 12] = [(); std::mem::size_of::<JobSpan>()];

/// Bytes to clear immediately before and after a copy job when reusing an
/// existing output file.
#[derive(Clone, Copy)]
pub struct JobGap {
    pub leading: u32,
    pub trailing: u32,
}

const _: [(); 8] = [(); std::mem::size_of::<JobGap>()];

/// Dynamic-linking facts consulted while applying static relocations.
///
/// This deliberately excludes dynamic strings, symbol records, relocation
/// output sections, and loader tags: application only needs to recognize
/// preemptible PLT targets.
#[derive(Clone, Copy)]
pub struct DynamicLayout<'a> {
    pub arch: Arch,
    pub shared: bool,
    pub preemptible: &'a GlobalSet,
    pub plt_map: &'a FxHashMap<GlobalId, PltSlotId>,
    pub plt_sec: Option<OutputSectionId>,
}

impl DynamicLayout<'_> {
    #[inline]
    pub fn plt_addr(&self, outsecs: &[OutputSection], global: GlobalId) -> Option<u64> {
        let section = &outsecs[self.plt_sec?.index()];
        let entry = *self.plt_map.get(&global)?;
        Some(section.addr + self.arch.plt0_size() + entry.byte_offset(PLT_ENTRY_SIZE))
    }
}

/// Final-layout facts shared by relocation application.
///
/// Constructed once per copy worker setup and then borrowed through the hot
/// loops. Keeping the view here prevents architecture crates from depending
/// on the much larger final `Layout` phase bag.
#[derive(Clone, Copy)]
pub struct RelocationLayout<'a, 'link> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub values: &'a [&'link [SymbolValue]],
    pub merge_sym: &'a [&'link [bool]],
    pub many_merge_frags: bool,
    pub got: &'a GotTable,
    pub got_addr: u64,
    pub got_base: u64,
    pub got_addr_off_global: &'a [Option<bald_layout_types::GotOffset>],
    pub tp_addr: u64,
    pub tls_vaddr: u64,
    pub shared: bool,
    pub dynamic: Option<DynamicLayout<'a>>,
    pub deletions: &'a Deletions,
    pub gp_addr: Option<u64>,
    pub veneer_route: &'a FxHashMap<u64, u64>,
}

impl<'a, 'link> RelocationLayout<'a, 'link> {
    /// Snapshot the exact immutable state relocation application consumes.
    pub fn from_layout(layout: &'a Layout<'link>) -> Self {
        Self {
            arch: layout.arch,
            outsecs: &layout.outsecs,
            placements: &layout.placements,
            merge: &layout.merge,
            values: &layout.values,
            merge_sym: &layout.merge_sym,
            many_merge_frags: layout.many_merge_frags,
            got: &layout.got,
            got_addr: layout.got_addr,
            got_base: layout.got_base,
            got_addr_off_global: &layout.got_addr_off_global,
            tp_addr: layout.tp_addr,
            tls_vaddr: layout.tls.map(|tls| tls.vaddr).unwrap_or(0),
            shared: layout.shared,
            dynamic: layout.dynamic.as_ref().map(|dynamic| DynamicLayout {
                arch: dynamic.metadata.arch,
                shared: dynamic.metadata.shared,
                preemptible: &dynamic.metadata.preemptible,
                plt_map: &dynamic.metadata.plt_map,
                plt_sec: dynamic.layout.plt.map(|plt| plt.code),
            }),
            deletions: &layout.deletions,
            gp_addr: layout.gp_addr,
            veneer_route: &layout.veneer_route,
        }
    }
}
