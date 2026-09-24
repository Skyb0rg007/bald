//! Shared output-copy and relocation-application job descriptions.

use bald_elf::Arch;
use bald_input_types::{GlobalId, InputSectionId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_layout_types::GotTable;
use bald_layout_types::Layout;
use bald_layout_types::PLT_ENTRY_SIZE;
use bald_layout_types::PltSlotId;
use rustc_hash::FxHashMap;

/// A native-address-space output range prepared before copy workers start.
///
/// Both components use the native address width, so consumers never narrow
/// layout values in a hot loop. Keeping the length preserves the compact
/// start-plus-length representation used by the copy machinery.
#[derive(Clone, Copy)]
pub struct OutputRange {
    start: usize,
    len: usize,
}

impl OutputRange {
    /// Construct a range whose ordering and output bounds were proven by an
    /// earlier phase.
    ///
    /// # Safety
    ///
    /// `start + len` must not overflow, and the complete range must belong to
    /// the output image used by every consumer of the returned value.
    #[inline(always)]
    pub const unsafe fn new_unchecked(start: usize, len: usize) -> Self {
        Self { start, len }
    }

    #[inline(always)]
    pub const fn start(self) -> usize {
        self.start
    }

    #[inline(always)]
    pub const fn end(self) -> usize {
        self.start + self.len
    }

    #[inline(always)]
    pub const fn len(self) -> usize {
        self.len
    }

    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

const _: [(); 16] = [(); std::mem::size_of::<OutputRange>()];

#[derive(Clone, Copy)]
pub struct Job {
    pub section: InputSectionId,
    pub output: OutputRange,
    /// Virtual address of this input section's placement.
    pub addr: u64,
}

const _: [(); 32] = [(); std::mem::size_of::<Job>()];

/// One contiguous run of copy jobs targeting the same output section.
#[derive(Clone, Copy)]
pub struct JobSpan {
    pub output_section: OutputSectionId,
    start: u32,
    len: u32,
}

impl JobSpan {
    #[inline]
    pub const fn new(output_section: OutputSectionId, start: u32, len: u32) -> Self {
        Self {
            output_section,
            start,
            len,
        }
    }

    #[inline]
    pub fn range(self) -> std::ops::Range<usize> {
        let start = self.start as usize;
        start..start + self.len as usize
    }
}

const _: [(); 12] = [(); std::mem::size_of::<JobSpan>()];

/// Bytes to clear immediately before and after a copy job when reusing an
/// existing output file.
#[derive(Clone, Copy)]
pub struct JobGap {
    leading: u32,
    trailing: u32,
}

impl JobGap {
    #[inline]
    pub const fn new(leading: u32, trailing: u32) -> Self {
        Self { leading, trailing }
    }

    #[inline]
    pub const fn leading(self) -> usize {
        self.leading as usize
    }

    #[inline]
    pub const fn trailing(self) -> usize {
        self.trailing as usize
    }

    #[inline]
    pub fn set_trailing(&mut self, trailing: u32) {
        self.trailing = trailing;
    }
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
    pub plt_header_size: u64,
    /// A loader will run: a library, or an executable with an interpreter.
    pub loader: bool,
}

impl DynamicLayout<'_> {
    #[inline]
    pub fn plt_addr(&self, outsecs: &[OutputSection], global: GlobalId) -> Option<u64> {
        let section = &outsecs[self.plt_sec?.index()];
        let entry = *self.plt_map.get(&global)?;
        Some(section.addr + self.plt_header_size + entry.byte_offset(PLT_ENTRY_SIZE))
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
    pub x86_jump_flips: &'a FxHashMap<InputSectionId, bald_layout_types::X86JumpFlip>,
    pub branch_routes: Option<&'a FxHashMap<u64, u64>>,
    pub veneer_route: &'a bald_veneer_routes::VeneerRoutes,
    /// `_DYNAMIC`, or zero in a static image (s390x's GOT[0]).
    pub dynamic_addr: u64,
}

impl<'a, 'link> RelocationLayout<'a, 'link> {
    /// Snapshot the exact immutable state relocation application consumes.
    pub fn from_layout(layout: &'a Layout<'link>) -> Self {
        Self {
            arch: layout.target.arch,
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            merge: &layout.sections.merge,
            values: &layout.symbols.values,
            merge_sym: &layout.symbols.merge_sym,
            many_merge_frags: layout.sections.many_merge_frags,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            got_base: layout.synthetic.got_base,
            got_addr_off_global: &layout.synthetic.got_addr_off_global,
            tp_addr: layout.synthetic.tp_addr,
            tls_vaddr: layout.synthetic.tls.map(|tls| tls.vaddr).unwrap_or(0),
            shared: layout.dynamic.shared,
            dynamic: layout.dynamic.info.as_ref().map(|dynamic| DynamicLayout {
                arch: dynamic.metadata.arch,
                shared: dynamic.metadata.shared,
                preemptible: &dynamic.metadata.preemptible,
                plt_map: &dynamic.metadata.plt_map,
                plt_sec: dynamic.layout.plt.map(|plt| plt.code),
                plt_header_size: dynamic.layout.plt.map_or(0, |plt| plt.header_size),
                loader: dynamic.metadata.shared || dynamic.layout.interp_sec.is_some(),
            }),
            deletions: &layout.relocations.deletions,
            gp_addr: layout.synthetic.gp_addr,
            x86_jump_flips: &layout.relocations.x86_jump_flips,
            branch_routes: (!layout.relocations.branch_routes.is_empty())
                .then_some(&layout.relocations.branch_routes),
            veneer_route: &layout.relocations.veneer_route,
            dynamic_addr: layout.dynamic.info.as_ref().map_or(0, |dynamic| {
                layout.sections.outsecs[dynamic.layout.dynamic_sec.index()].addr
            }),
        }
    }
}

/// The PLT entry a call to an undefined weak symbol takes in a dynamic
/// executable, when layout gave it one. Only call relocations route through
/// it: an address reference must still read zero.
#[cold]
pub fn weak_call_plt(
    obj: &bald_input_types::ObjectFile<'_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    sym_idx: usize,
    rtype: u32,
) -> Option<i64> {
    let dynamic = layout.dynamic.as_ref()?;
    let call = match layout.arch {
        bald_elf::Arch::X86_64 => rtype == bald_elf::R_X86_64_PLT32,
        bald_elf::Arch::X86 => rtype == bald_elf::R_386_PLT32,
        bald_elf::Arch::Aarch64 => {
            rtype == bald_elf::R_AARCH64_CALL26 || rtype == bald_elf::R_AARCH64_JUMP26
        }
        bald_elf::Arch::S390x => rtype == bald_elf_s390x::R_390_PLT32DBL,
        _ => false,
    };
    if dynamic.shared || !call || sym_idx < obj.first_global {
        return None;
    }
    let global = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
    matches!(
        resolution.globals[global.index()].def,
        bald_resolve_types::Definition::WeakUndef
    )
    .then(|| dynamic.plt_addr(layout.outsecs, global))
    .flatten()
    .map(|address| address as i64)
}
