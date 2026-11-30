use bald_got_types::{GotEntry, GotTable, GotTarget};
pub mod options;
pub mod site;

use bald_elf_types::Arch;
use bald_input_types::{
    FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile, SectionRelocationId, SymbolValue,
};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_layout_types::IpltTable;
use bald_layout_types::Layout;
use bald_layout_types::PltSlotId;

use bald_resolve_types::Resolution;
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

/// Prefetch hints for a worker walking `jobs` in order. Each job reads its
/// object's section-table fields, then the section header (which may straddle
/// two cache lines), then the section's bytes, each scattered over the
/// inputs. Fetch them 24, 16 and (when `source`) 8 jobs ahead, so each stage
/// finds the previous one's line cached.
#[inline]
pub fn prefetch_job_source(files: &[FileRef<'_>], jobs: &[Job], index: usize, source: bool) {
    use bald_parallel_write::prefetch_read;
    let file = |job: &Job| files.get(job.section.file().index()).copied();
    let headers = |job: &Job| {
        let file = file(job)?;
        let index = job.section.section().index();
        Some((file, file.sections.get(index)?, file.sections.get(index + 1)))
    };
    if let Some(file) = jobs.get(index + 24).and_then(file) {
        prefetch_read(&file.sections);
        prefetch_read(&file.decompressed);
    }
    if let Some((_, shdr, next)) = jobs.get(index + 16).and_then(headers) {
        // A 64-byte header not aligned to its line ends in the line where
        // the next header starts.
        prefetch_read(shdr);
        if let Some(next) = next {
            prefetch_read(next);
        }
    }
    if source
        && let Some((file, shdr, _)) = jobs.get(index + 8).and_then(headers)
        && let Some(first) = file.data.get(shdr.sh_offset as usize)
    {
        prefetch_read(first);
    }
}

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
        Self { output_section, start, len }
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
    /// Active MTE membership, shared with the final descriptor/relocation state.
    pub memtag: Option<&'a bald_aarch64_memtag::relocations::Tags>,
    pub recovered_direct: Option<&'a bald_reloc_recovery_records::DirectSites>,
    arch: Arch,
    pub shared: bool,
    pub preemptible: &'a GlobalSet,
    pub plt_map: &'a FxHashMap<GlobalId, PltSlotId>,
    pub plt_sec: Option<OutputSectionId>,
    /// Actual generated loader slot table, independent of script section names.
    pub plt_got_addr: u64,
    pub plt_header_size: u64,
    plt_entry_size: u64,
    /// A loader will run: a library, or an executable with an interpreter.
    pub loader: bool,
}

impl DynamicLayout<'_> {
    #[inline]
    pub fn plt_addr(&self, outsecs: &[OutputSection], global: GlobalId) -> Option<u64> {
        let section = &outsecs[self.plt_sec?];
        let entry = *self.plt_map.get(&global)?;
        if self.arch == Arch::Sparc64 {
            // Past the small entries, SPARC's come in blocks.
            return Some(section.addr + bald_elf_sparc64_plt::plt_entry_offset(entry.get() as u64));
        }
        Some(section.addr + self.plt_header_size + entry.byte_offset(self.plt_entry_size))
    }

    /// The PLT entry of `global` when it is a preemptible export, which a
    /// call from the shared library exporting it goes through so the loader
    /// can interpose it.
    #[inline]
    pub fn preemptible_plt(&self, outsecs: &[OutputSection], global: GlobalId) -> Option<u64> {
        if self.shared || self.preemptible.contains(&global) { self.plt_addr(outsecs, global) } else { None }
    }
}

/// `--no-apply-dynamic-relocs`: what tells the writers which places a RELA
/// dynamic relocation fills, so they leave those zero as they write. The
/// dynamic writer decides the same way which of them get a record.
#[derive(Clone, Copy)]
pub struct UnappliedPlaces<'a> {
    /// Keep base-relative addends applied while clearing symbolic RELA places.
    pub apply_relative: bool,
    /// Per file, in section order: the absolute words that may need one.
    pub abs64_sites: &'a [Vec<SectionRelocationId>],
    /// The imports whose GOT slots the loader fills.
    pub glob_dat: &'a [GlobalId],
    /// RELR describes the base-relative places instead, from their contents.
    pub relr: bool,
}

impl<'a> UnappliedPlaces<'a> {
    /// The places of `layout`, when it has dynamic relocations at all.
    pub fn of(layout: &'a Layout<'_>) -> Option<Self> {
        let dynamic = layout.dynamic.info.as_ref()?;
        dynamic.layout.rela_dyn_sec?;
        Some(Self {
            apply_relative: false,
            abs64_sites: &layout.relocations.abs64_sites,
            glob_dat: &dynamic.metadata.glob_dat,
            relr: dynamic.layout.relr_dyn_sec.is_some(),
        })
    }
}

/// Final-layout facts shared by relocation application.
///
/// Constructed once per copy worker setup and then borrowed through the hot
/// loops. Keeping the view here prevents architecture crates from depending
/// on the much larger final `Layout` phase bag.
#[derive(Clone, Copy)]
pub struct RelocationLayout<'a, 'link> {
    pub suppress_textrel: bool,
    pub report_errors: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub icf_folded: &'a bald_folded_sections::FoldedSections,
    pub arch: Arch,
    segments: &'a [bald_layout_placement::Segment],
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    /// Discarded debug COMDAT members and their kept twins.
    pub debug_twins: &'a std::sync::OnceLock<bald_comdat_twins::index::TwinIndex<'link>>,
    pub merge: &'a [FragMap<'link>],
    pub values: &'a [&'link [SymbolValue]],
    pub symbol_flags: &'a [&'link [u8]],
    pub many_merge_frags: bool,
    pub got: &'a GotTable,
    pub got_addr: u64,
    pub ppc64_toc: u64,
    pub got_base: u64,
    pub got_addr_off_global: &'a [Option<bald_got_types::GotOffset>],
    pub tp_addr: u64,
    pub tls_vaddr: u64,
    pub shared: bool,
    pub dynamic: Option<DynamicLayout<'a>>,
    pub deletions: &'a Deletions,
    pub gp_addr: Option<u64>,
    pub x86_jump_flips: &'a FxHashMap<InputSectionId, bald_layout_types::X86JumpFlip>,
    pub branch_routes: Option<&'a bald_veneer_routes::VeneerRoutes>,
    pub veneer_route: &'a bald_veneer_routes::calls::CallRoutes,
    /// `_DYNAMIC`, or zero in a static image (s390x's GOT[0]).
    pub dynamic_addr: u64,
    /// The final per-global flag bytes (`bald_reloc_scan::GF_*`), for the
    /// targets whose relocations ask per-symbol questions the value table
    /// does not answer (ppc64: is the call bound through a stub, and where
    /// is the local entry point).
    pub global_flags: &'a [u8],
    /// Input objects for symbol-size relocations and ppc64 ELFv1 callee
    /// descriptors. Each relocation-application caller must supply them.
    pub files: &'a [FileRef<'link>],
    /// A position-independent executable (`shared` says library).
    pub pie: bool,
    /// `-z call-nop=`: how a relaxed x86 GOT call is padded.
    pub x86_call_nop: bald_args_elf::CallNop,
    /// x86-64 GOT-load relaxation (off under `--no-relax`).
    pub x86_relax: bool,
    pub lld: bool,
    pub noinhibit_exec: bool,
    /// 32-bit ARM's TARGET1/TARGET2 readings and instruction rewrites.
    pub arm: bald_args_elf::ArmOptions,
    pub arm_cpu_arch: u64,
    /// A Thumb-only (M-profile) ARM output: every branch target is Thumb.
    pub arm_thumb_only: bool,
    /// Set when the places dynamic relocations fill are to stay zero.
    pub unapplied: Option<UnappliedPlaces<'a>>,
    /// The IFUNC stubs' targets, their resolvers in the same order, and
    /// the `.igot` slots the loader fills with the resolvers' answers.
    pub iplt: &'a IpltTable,
    pub iplt_resolvers: &'a [u64],
    /// The generated IFUNC code base, independent of script host names/extents.
    pub iplt_addr: u64,
    pub igot_addr: u64,
    /// `-z dead-reloc-in-nonalloc=GLOB=VALUE` rules, in order.
    pub dead_reloc: &'a [(String, u64)],
}

impl<'a, 'link> RelocationLayout<'a, 'link> {
    /// Snapshot the exact immutable state relocation application consumes.
    pub fn from_layout(layout: &'a Layout<'link>, files: &'a [FileRef<'link>]) -> Self {
        Self {
            suppress_textrel: false,
            report_errors: None,
            arch: layout.target.arch,
            segments: &layout.image.segments,
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            icf_folded: &layout.sections.icf_folded,
            debug_twins: &layout.sections.debug_twins,
            merge: &layout.sections.merge,
            values: &layout.symbols.values,
            symbol_flags: &layout.symbols.symbol_flags,
            many_merge_frags: layout.sections.many_merge_frags,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            ppc64_toc: layout.synthetic.ppc64_toc,
            got_base: layout.synthetic.got_base,
            got_addr_off_global: &layout.synthetic.got_addr_off_global,
            tp_addr: layout.synthetic.tp_addr,
            tls_vaddr: layout.synthetic.tls.map(|tls| tls.vaddr).unwrap_or(0),
            shared: layout.dynamic.shared,
            dynamic: layout.dynamic.info.as_ref().map(|dynamic| DynamicLayout {
                memtag: dynamic.layout.memtag_globals.as_ref().map(|state| &state.tags),
                recovered_direct: dynamic.metadata.recovered_direct.as_deref(),
                arch: dynamic.metadata.arch,
                shared: dynamic.metadata.shared,
                preemptible: &dynamic.metadata.preemptible,
                plt_map: &dynamic.metadata.plt_map,
                plt_sec: dynamic.layout.plt.entries().map(|plt| plt.code),
                plt_got_addr: dynamic.layout.plt.entries().map_or(0, |plt| layout.sections.outsecs[plt.got].addr),
                plt_header_size: dynamic.layout.plt.entries().map_or(0, |plt| plt.header_size | u64::from(plt.thumb)),
                plt_entry_size: dynamic.layout.plt.entries().map_or(0, |plt| plt.entry_size),
                loader: dynamic.metadata.shared || dynamic.layout.interp_sec.is_some(),
            }),
            deletions: &layout.relocations.deletions,
            gp_addr: layout.synthetic.gp_addr,
            x86_jump_flips: &layout.relocations.x86_jump_flips,
            branch_routes: (!layout.relocations.branch_routes.is_empty()).then_some(&layout.relocations.branch_routes),
            veneer_route: &layout.relocations.veneer_route,
            dynamic_addr: layout
                .dynamic
                .info
                .as_ref()
                .map_or(0, |dynamic| layout.sections.outsecs[dynamic.layout.dynamic_sec].addr),
            global_flags: &layout.relocations.global_flags,
            files,
            pie: layout.image.pie,
            x86_call_nop: layout.target.x86_call_nop,
            x86_relax: layout.target.x86_relax,
            lld: layout.target.lld,
            noinhibit_exec: layout.image.noinhibit_exec,
            arm: layout.target.arm,
            arm_cpu_arch: layout.target.arm_cpu_arch,
            arm_thumb_only: layout.metadata.arm_thumb(layout.target.arch),
            dead_reloc: &layout.image.dead_reloc,
            unapplied: None,
            iplt: &layout.synthetic.iplt,
            iplt_resolvers: &layout.synthetic.iplt_resolvers,
            iplt_addr: layout.synthetic.iplt_addr,
            igot_addr: layout.synthetic.igot_addr,
        }
    }

    /// Supply the defining objects for size relocations and ELFv1 descriptors.
    pub fn with_files(self, files: &'a [FileRef<'link>]) -> Self {
        Self { files, ..self }
    }

    /// Whether resolution left this symbol undefined and weak. A weak
    /// input declaration may instead bind to a definition in another file.
    #[inline(always)]
    pub fn undefined_weak(&self, obj: &ObjectFile<'_>, resolution: &Resolution<'_>, symbol: InputSymbolId) -> bool {
        let Some(index) = symbol.sym.index().checked_sub(obj.first_global) else {
            return false;
        };
        let global = resolution.file_globals[symbol.file.index()][index];
        self.global_flags[global.index()] & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
            && resolution.globals[global.index()].is_unbound_weak()
    }

    #[inline(always)]
    pub fn weak_tls(&self, obj: &ObjectFile<'_>, resolution: &Resolution<'_>, symbol: InputSymbolId) -> bool {
        let Some(index) = symbol.sym.index().checked_sub(obj.first_global) else {
            return false;
        };
        let global = resolution.file_globals[symbol.file.index()][index];
        let flags = self.global_flags[global.index()];
        flags & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
            // LLD's local TLS expressions give an undefined weak symbol
            // offset zero even when a DSO makes it loader-bindable.
            && (self.lld || flags & bald_reloc_scan::GF_INTERPOSABLE == 0)
            && resolution.globals[global.index()].is_unbound_weak()
    }

    /// TP itself is the LLD value of an unbound weak TLS symbol.
    #[inline(always)]
    pub fn tls_symbol(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        symbol: InputSymbolId,
        value: i64,
    ) -> i64 {
        if value == 0 && self.lld && self.weak_tls(obj, resolution, symbol) { self.tp_addr as i64 } else { value }
    }

    /// The address of `symbol`'s GOT entry of one kind (allocated in scan).
    #[inline]
    pub fn got_slot(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        symbol: InputSymbolId,
        kind: fn(GotTarget) -> GotEntry,
    ) -> anyhow::Result<u64> {
        let target = bald_reloc::got_target(obj, resolution, symbol)?;
        Ok(self.got_addr.wrapping_add(self.got.offset_of(kind(target))?))
    }

    /// The dynamic writer's rule for a symbolic word relocation on a REL
    /// target: an import with no canonical address in this image, or a
    /// preemptible export. Only an allocated word gets a dynamic relocation;
    /// a debug section's keeps S + A. The writer stores the addend in the
    /// word while this pass runs, so the pass must store the same addend.
    #[inline]
    pub fn symbolic_word(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        job: &Job,
        global: Option<GlobalId>,
        symbol: i64,
    ) -> bool {
        obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC != 0
            && global.zip(self.dynamic.as_ref()).is_some_and(|(global, dynamic)| {
                dynamic.preemptible.contains(&global)
                    || self.global_flags[global.index()]
                        & (bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_INTERPOSABLE)
                        == (bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_INTERPOSABLE)
                    || matches!(resolution.globals[global.index()].def, bald_resolve_types::Definition::Dynamic { .. })
                        && (dynamic.shared || symbol == 0)
            })
    }

    /// The value `symbolic_word` weighs for a word naming `global`: none
    /// (0) for an import whose PLT entry is not its address (a plain entry
    /// for calls), which the dynamic writer leaves to the loader. Kept out
    /// of line, off the other targets' paths.
    #[inline(never)]
    pub fn word_symbol(&self, global: Option<GlobalId>, symbol: i64) -> i64 {
        match global {
            Some(g) if self.global_flags[g.index()] & bald_reloc_scan::GF_BASE_REL == 0 => 0,
            _ => symbol,
        }
    }

    /// Whether this allocated word is filled by a symbolic dynamic relocation.
    #[inline]
    pub fn symbolic_rela_word(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        job: &Job,
        index: usize,
    ) -> bool {
        let section = job.section.section().index();
        let symbol = InputSymbolId::new(job.section.file(), bald_input_types::SymbolId::from_usize_unchecked(index));
        self.pie
            && obj.sections[section].sh_flags & bald_elf_types::SHF_ALLOC != 0
            && self.dynamic.as_ref().is_some_and(|dynamic| {
                bald_reloc::symbolic_word_gidx(
                    obj,
                    resolution,
                    (dynamic.preemptible, self.global_flags),
                    section,
                    symbol,
                    true,
                )
                .is_some()
            })
    }

    /// Applied x86-64 symbolic RELA words hold A, while relative words hold S+A.
    #[inline(always)]
    pub fn applied_symbolic_word(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        job: &Job,
        index: usize,
    ) -> bool {
        self.unapplied.is_some_and(|places| places.apply_relative)
            && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC != 0
            && index
                .checked_sub(obj.first_global)
                .and_then(|local| resolution.file_globals[job.section.file().index()].get(local))
                .is_some_and(|global| {
                    self.global_flags[global.index()]
                        & (bald_reloc_scan::GF_INTERPOSABLE | bald_reloc_scan::GF_BASE_REL)
                        == bald_reloc_scan::GF_INTERPOSABLE
                })
    }

    /// A SIZE relocation's symbol size, unless a dynamic record supplies it
    /// at load time (`bald_reloc::size_in_place`).
    #[inline(always)]
    pub fn size_in_place(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        section: usize,
        symbol: InputSymbolId,
    ) -> Option<u64> {
        let alloc = obj.sections[section].sh_flags & bald_elf_types::SHF_ALLOC != 0;
        if alloc
            && matches!(self.arch, Arch::X86_64 | Arch::X86)
            && let Some(global) = symbol
                .sym
                .index()
                .checked_sub(obj.first_global)
                .and_then(|i| resolution.file_globals[symbol.file.index()].get(i))
        {
            let flags = self.global_flags[global.index()];
            if self.arch == Arch::X86_64
                && !self.lld
                && flags & bald_reloc_scan::GF_DYNAMIC == 0
                && resolution.globals[global.index()].visibility() == 3
            {
                return Some(bald_reloc::symbol_size(self.files, obj, resolution, symbol, Some(self.deletions)));
            }
            // ld.lld: an executable's read-only site naming a copy or a
            // canonical PLT entry holds its size at link time (the scan's
            // choice under `-z text`; under `-z notext` an x86-64 record
            // writes the same value again).
            let copied = !self.shared
                && matches!(self.arch, Arch::X86_64 | Arch::X86)
                && flags & bald_reloc_scan::GF_BASE_REL != 0
                && (!self.lld || obj.sections[section].sh_flags & bald_elf_types::SHF_WRITE == 0);
            if copied {
                if self.lld
                    && matches!(
                        resolution.globals[global.index()].def,
                        bald_resolve_types::Definition::Dynamic {
                            sym_type: bald_elf_types::STT_FUNC | bald_elf_types::STT_GNU_IFUNC,
                            ..
                        }
                    )
                {
                    return Some(0);
                }
                return Some(bald_reloc::symbol_size(self.files, obj, resolution, symbol, Some(self.deletions)));
            }
            if flags & bald_reloc_scan::GF_STATIC_SIZE != 0 || copied {
                return Some(if self.lld {
                    bald_reloc::symbol_size(self.files, obj, resolution, symbol, Some(self.deletions))
                } else {
                    0
                });
            }
        }
        let preemptible = self.dynamic.as_ref().map(|dynamic| dynamic.preemptible);
        bald_reloc::size_in_place(self.files, obj, resolution, preemptible, self.deletions, alloc, symbol)
    }

    /// Match the scan's loader-binding decision, including undefined weak
    /// TLS that a preloaded library can supply. Hidden/static weak symbols
    /// and `-z nodynamic-undefined-weak` remain locally resolved.
    #[inline]
    pub fn tls_loader_bound(&self, obj: &ObjectFile<'_>, resolution: &Resolution<'_>, symbol: InputSymbolId) -> bool {
        symbol
            .sym
            .index()
            .checked_sub(obj.first_global)
            .and_then(|index| resolution.file_globals[symbol.file.index()].get(index))
            .is_some_and(|global| self.global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0)
    }

    /// The GOT slot of a general-dynamic TLS access (a TLSDESC descriptor or
    /// a tls_index pair, `kept`) as the scan allocated it: `kept`'s in a
    /// shared library; in an executable, which relaxes the access, a
    /// TP-offset slot for a thread-local the loader places, none otherwise.
    #[inline(always)]
    pub fn general_dynamic_slot(
        &self,
        obj: &ObjectFile<'_>,
        resolution: &Resolution<'_>,
        symbol: InputSymbolId,
        kept: fn(GotTarget) -> GotEntry,
    ) -> anyhow::Result<Option<u64>> {
        Ok(if self.shared {
            Some(self.got_slot(obj, resolution, symbol, kept)?)
        } else if self.tls_loader_bound(obj, resolution, symbol) {
            Some(self.got_slot(obj, resolution, symbol, GotEntry::TpOff)?)
        } else {
            None
        })
    }
}

impl RelocationLayout<'_, '_> {
    /// Static-base lookup is confined to ARM SB relocations.
    #[inline]
    pub fn arm_static_base(&self, rtype: u32, symbol: i64) -> i64 {
        if !matches!(rtype, 9 | 70..=89) {
            return 0;
        }
        // AAELF32 uses one word-aligned addressing origin per output segment.
        self.segments
            .iter()
            .find(|seg| seg.vaddr <= symbol as u64 && (symbol as u64 - seg.vaddr) < seg.memsz)
            .map_or(0, |seg| (seg.vaddr & !3) as i64)
    }
}
