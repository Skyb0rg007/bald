use bstr::BString;
pub mod data_crcs;
pub mod synthetics;
use anyhow::{Context, Result};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_export as export;
use bald_pe_export_request::AssignedExport;
use bald_pe_import as import;
use bald_pe_section_gc::gc::GcOptions;
use bald_pe_section_icf::IcfOptions;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::{DebugPlan, OutSec, Placement, TraditionalImportPlan, ValidationOptions, validate_options};
use bald_pe_write_sections::plan_with_security_timed as plan_sections;
use bald_pe_write_symbols::{imports, symbols};
use bald_pe_write_types::{OutputSectionId, RelocationSite};
use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
#[derive(Clone, Copy)]
pub struct MergedSection {
    pub target: OutputSectionId,
    pub offset: u64,
}
pub struct Prepared<'a> {
    pub script_outputs: Vec<Option<OutputSectionId>>,
    pub deferred_merges: Vec<(&'a [u8], &'a [u8])>,
    pub merged: Vec<Option<MergedSection>>,
    pub original_sizes: Vec<u64>,
    pub warnings: Vec<bald_pe_warning::Warning>,
    pub runtime_pseudo_reloc: Option<(OutputSectionId, u64, u64)>,
    pub comdats: Vec<Vec<Option<bald_pe_comdat::Comdat<'a>>>>,
    pub gnu_ld: bool,
    pub demangle: bool,
    pub file_align: u64,
    pub sect_align: u64,
    pub arm64: bool,
    pub i386: bool,
    /// The image carries no base relocations (`--disable-reloc-section`).
    pub fixed: bool,
    pub thunk_size: u64,
    pub thunk_offsets: Vec<u64>,
    pub outsecs: Vec<OutSec>,
    pub out_index: FxHashMap<&'a [u8], OutputSectionId>,
    pub placements: Vec<Vec<Placement>>,
    pub traditional_import: Option<TraditionalImportPlan>,
    pub directive_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub alternate_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    pub weak_aliases: Vec<(&'a [u8], &'a [u8])>,
    pub local_weak: Vec<bald_pe_weak::Alias<'a>>,
    pub coff_weak_by_source: FxHashMap<&'a [u8], &'a [u8]>,
    /// lld-link's one-pass `/ALTERNATENAME` (`PrepareOptions`).
    pub one_hop_alternates: bool,
    pub ctor_list_out: Option<OutputSectionId>,
    pub dtor_list_out: Option<OutputSectionId>,
    pub common_place: FxHashMap<&'a [u8], u64>,
    pub common_out: Option<OutputSectionId>,
    /// Each common symbol's (offset, size) in `common_out`.
    pub common_spans: Vec<(u64, u64)>,
    pub forced_symbols: Vec<&'a [u8]>,
    pub forced_imports: FxHashSet<&'a [u8]>,
    pub thunk_syms: Vec<BString>,
    pub idata_plan: import::Idata,
    pub delay_plan: import::delay::Plan,
    pub delay_layout: Option<DelayLayout>,
    pub idata_section: Option<IdataSection>,
    pub export_requests: Vec<AssignedExport>,
    /// lld-link's: the export requests merging ignored whose other targets must resolve too (`bald_pe_write_exports::ExportPlan::dropped`).
    pub dropped_exports: Vec<(BString, BString)>,
    pub edata_plan: Option<export::Edata>,
    pub thunk_base: u64,
    pub text_idx: Option<OutputSectionId>,
    pub edata_offset: u64,
    pub script_reloc: Option<(OutputSectionId, u64, u64)>,
    pub edata_idx: Option<OutputSectionId>,
    pub debug_plan: Option<DebugPlan>,
    pub arm64_range_thunks: FxHashMap<RelocationSite, bald_pe_write_types::RangeThunk>,
    pub order: Vec<OutputSectionId>,
    /// Per output section, the empty tail an incremental link leaves for a re-placing patch: (offset in the section, length). Empty elsewhere.
    pub reserves: Vec<(u64, u64)>,
}
impl Prepared<'_> {
    /// The outputs GNU ld's SizeOfInitializedData leaves out: bfd counts
    /// SEC_DATA, which an input section or a table the linker builds gives
    /// an output, and script data statements (`LONG`) alone do not, except
    /// in `.idata`, which GNU ld 2.44 counts even holding only its terminator,
    /// and the `.reloc` it builds.
    pub fn statement_only(&self) -> Vec<bool> {
        let counted = |out: &OutSec| matches!(out.name.as_slice(), b".idata" | b".reloc");
        let mut only: Vec<bool> = self.outsecs.iter().map(|out| self.gnu_ld && !counted(out)).collect();
        let fed = self.placements.iter().flatten().filter(|p| !p.dropped).map(|p| p.out);
        let tables = [self.edata_idx, self.debug_plan.as_ref().map(|d| d.out), self.common_out, self.text_idx];
        let imports = [self.idata_section.map(IdataSection::id)]
            .into_iter()
            .chain([self.traditional_import.filter(|i| i.iat_size != 0).map(|i| i.out)]);
        let built = [self.runtime_pseudo_reloc.filter(|t| t.2 != 0).map(|t| t.0), self.script_reloc.map(|t| t.0)]
            .into_iter()
            .chain(self.delay_layout.iter().flat_map(|d| [Some(d.data), Some(d.writable)]));
        for out in fed.chain(tables.into_iter().chain(imports).chain(built).flatten()) {
            if let Some(slot) = only.get_mut(self.canonical(out).index()) {
                *slot = false;
            }
        }
        only
    }
    /// Eligibility for native metadata reservations before final output merges.
    #[inline]
    pub fn native_candidate(&self, opts: &bald_pe_write_plan::PeOptions, objects: &[CoffObject<'_>]) -> bool {
        opts.incremental
        && opts.script_sections.is_none()
        && opts.section_starts.is_empty()
        && opts.incremental_record
        // Private ABS and section defaults publish an exact owner/election forest. The recorder still requires that forest before saving state.
        && self.local_weak.iter().all(|a| {
            let section = objects[a.object].symbols[a.target.index()].section_number;
            section == bald_coff_types::IMAGE_SYM_ABSOLUTE || section > 0
        })
        && !opts.icf.enabled()
        && !opts.fixed
        && !(opts.call_graph_profile_sort
            && (!opts.call_graph_order.is_empty()
                || !opts.call_graph_order_file && objects.iter().any(|o| {
                    (0..o.sections.len())
                        .any(|si| o.section_name_at(si) == b".llvm.call-graph-profile")
                })))
    }
    pub fn thunk_offset(&self, index: usize) -> Option<u64> {
        self.thunk_offsets.get(index).copied().or_else(|| (index as u64).checked_mul(self.thunk_size))
    }
    pub fn original_size(&self, out: OutputSectionId) -> u64 {
        self.original_sizes.get(out.index()).copied().unwrap_or(self.outsecs[out.index()].size)
    }
    /// LLD's original textSec survives a rename. An actual merge into an
    /// existing output leaves an empty textSec, so its header fields stay zero.
    pub fn header_text_section(&self) -> Option<OutputSectionId> {
        let alias = *self.out_index.get(b".text".as_slice())?;
        if self.outsecs[alias.index()].name == b".text" {
            return Some(alias);
        }
        self.outsecs
            .iter()
            .position(|section| section.name == b".text")
            .map(OutputSectionId::from_usize_unchecked)
            .or(Some(alias))
    }
    pub fn canonical(&self, out: OutputSectionId) -> OutputSectionId {
        self.merged.get(out.index()).copied().flatten().map_or(out, |merged| merged.target)
    }
}
#[derive(Clone, Copy)]
pub struct PrepareOptions<'a> {
    pub script_sections: Option<&'a bald_script_sections::Sections>,
    pub image_base: u64,
    pub command_absolute_values: &'a [u64],
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    /// Objects receiving incremental growth slots, if enabled.
    pub slotted: Option<&'a rustc_hash::FxHashSet<String>>,
    pub gc_entry: Option<&'a str>,
    pub icf: bald_pe_write_plan::IcfMode,
    pub call_graph: bald_pe_section_plan::CallGraphOptions<'a>,
    pub discovery: bald_pe_section_discovery::DiscoveryOptions,
    pub delay_load: &'a [String],
    pub validation: ValidationOptions,
    pub exports: bald_pe_write_exports::ExportOptions<'a>,
    pub synthetics: SyntheticOptions<'a>,
    /// lld-link's `/ALTERNATENAME`, which follows no chain of directives.
    pub one_hop_alternates: bool,
    /// GNU ld's PE driver, rather than either LLD frontend.
    pub gnu_ld: bool,
    pub fixed: bool,
    pub demangle: bool,
    pub mingw_driver: bool,
    pub safe_seh: bool,
    /// Duplicate weak definitions: error, or warning under `/FORCE:MULTIPLE`.
    pub duplicate_weak: Option<bool>,
    pub msvc_weak: bool,
    /// Diagnose native LINK conflicts between absolute and section or earlier common definitions.
    pub strict_msvc_absolutes: bool,
    pub entry: &'a str,
}
#[derive(Clone, Copy)]
pub struct SyntheticOptions<'a> {
    /// The extended DLL characteristics record (CET_COMPAT is 1); zero writes none.
    pub ex_dll_characteristics: u32,
    /// `/BUILD-ID`: a CodeView record even without a PDB.
    pub build_id: bool,
    pub build_id_guid: Option<[u8; 16]>,
    /// GNU ld's `.buildid` section for the debug directory.
    pub gnu_debug_directory: bool,
    /// lld-link's `/DEBUG:DWARF`: a CodeView record of zeros.
    pub debug_record: bool,
    /// `/NODBGDIRMERGE`: the debug directory in its own `.cvinfo` section.
    pub separate_debug_directory: bool,
    pub guard_cf: bool,
    pub function_pad_min: u32,
    pub timestamp: u32,
    pub machine: u16,
    pub section_alignment: u32,
    pub pdb_path: Option<&'a str>,
    pub repro: bool,
    /// `/FORCE:UNRESOLVED`: undefined symbols become absolute zero.
    pub force_unresolved: bool,
    /// lld-link's `/SECTIONLAYOUT`: these output sections first, in order.
    pub section_layout: &'a [Vec<u8>],
}
#[derive(Clone, Copy)]
pub struct DelayLayout {
    pub data: OutputSectionId,
    pub writable: OutputSectionId,
    pub writable_off: u64,
    pub text: OutputSectionId,
    pub text_off: u64,
    pub pdata: OutputSectionId,
    pub pdata_off: u64,
    pub xdata: OutputSectionId,
    pub xdata_off: u64,
}
#[derive(Clone, Copy)]
pub enum IdataSection {
    Short(OutputSectionId),
    Mixed(OutputSectionId),
}
impl IdataSection {
    pub fn id(self) -> OutputSectionId {
        match self {
            Self::Short(index) | Self::Mixed(index) => index,
        }
    }
}
pub fn prepare_timed<'a>(
    objects: &'a [CoffObject<'a>],
    source_imports: &[ShortImport],
    opts: PrepareOptions<'a>,
    phase: &mut dyn FnMut(&str),
) -> Result<Prepared<'a>> {
    if !opts.gnu_ld {
        bald_coff::validate_fail_if_mismatch(objects)?;
    }
    let (file_align, sect_align, arm64, mut thunk_size) = validate_options(objects, source_imports, opts.validation)?;
    let thunk_alignment = if !opts.gnu_ld && opts.validation.machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64 {
        16
    } else if arm64 {
        4
    } else {
        1
    };
    thunk_size =
        bald_arithmetic::align_up_pow2(thunk_size + u64::from(opts.synthetics.function_pad_min), thunk_alignment);
    let i386 = opts.validation.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    // GC and safe ICF must see the same COFF targets as the export table, including decorated names that resolve through weak/alternate aliases.
    let export_requests =
        bald_pe_write_exports::collect(objects, source_imports, opts.exports, opts.exports.filter.i386)?;
    // lld-link takes an i386 `/ORDER` file's undecorated names as C names.
    let mingw = opts.exports.stdcall.mingw;
    let order: Vec<bstr::BString> = (opts.call_graph.order.iter())
        .map(|name| match bald_pe_write_types::lld_decorated(name.as_slice(), mingw) {
            false if i386 => bstr::BString::from([b"_".as_slice(), name.as_slice()].concat()),
            _ => name.clone(),
        })
        .collect();
    let call_graph = bald_pe_section_plan::CallGraphOptions { order: &order, ..opts.call_graph };
    let roots = symbols::export_roots(&export_requests, opts.entry);
    let mut sections = plan_sections(
        objects,
        opts.gc_entry.map(|entry| GcOptions {
            script_sections: opts.script_sections,
            command_absolute_values: opts.command_absolute_values,
            gnu_ld: opts.gnu_ld,
            i386,
            msvc_weak: opts.msvc_weak,
            prefer_nonzero_weak: !opts.gnu_ld && opts.duplicate_weak.is_none(),
            retain_mingw_personalities: !opts.gnu_ld && opts.discovery.mingw,
            entry,
            exports: &export_requests,
            export_all: opts.exports.all_symbols,
            filter: opts.exports.filter,
            imports: source_imports,
        }),
        IcfOptions {
            command_absolute_values: opts.command_absolute_values,
            reuse: opts.reuse,
            mode: opts.icf,
            exports: &export_requests,
            export_all: opts.exports.all_symbols,
            filter: opts.exports.filter,
        },
        opts.discovery,
        opts.slotted,
        (call_graph, opts.entry),
        phase,
    )?;
    if let Some(script) = opts.script_sections {
        bald_pe_script_plan::apply(objects, script, &mut sections, sect_align, opts.image_base)?;
    }
    phase("pe-section-layout");
    let one_hop = opts.one_hop_alternates.then_some(symbols::OneHop { roots: &roots, imports: source_imports });
    let mut symbols = symbols::plan(
        objects,
        opts.script_sections,
        &mut sections,
        source_imports,
        one_hop,
        opts.exports.stdcall,
        (
            !opts.gnu_ld && opts.duplicate_weak.is_none(),
            opts.mingw_driver,
            opts.exports.filter.i386,
            opts.gnu_ld,
            opts.msvc_weak,
            opts.strict_msvc_absolutes,
        ),
    )?;
    if let Some(warn) = opts.duplicate_weak {
        sections.warnings.extend(symbols::check_duplicate_weak(
            objects,
            &symbols,
            &sections.placements,
            warn,
            opts.msvc_weak,
        )?);
    }
    symbols::constant_import_aliases(source_imports, &symbols.defined, &mut symbols.alternate_by_source);
    phase("pe-symbol-plan");
    let imports = imports::plan(
        objects,
        (
            source_imports,
            opts.delay_load,
            opts.validation.machine,
            opts.safe_seh,
            opts.synthetics.guard_cf,
            (!opts.discovery.force_multiple).then_some(opts.gnu_ld || opts.gc_entry.is_none()),
            opts.gc_entry.is_some(),
            opts.gnu_ld,
        ),
        &mut sections,
        &symbols.defined,
        &symbols.alternate_by_source,
        &symbols.coff_weak_by_source,
        &roots,
    )?;
    phase("pe-import-plan");
    let input_edata = objects.iter().enumerate().any(|(oi, o)| {
        o.sections.iter().enumerate().any(|(si, h)| {
            o.section_name_at(si) == b".edata"
                && !sections.placements[oi][si].dropped
                && h.size_of_raw_data.max(h.virtual_size) > 0
        })
    });
    let exports = bald_pe_write_exports::plan(
        objects,
        &sections.placements,
        &symbols.common_place,
        opts.exports,
        opts.exports.filter.i386,
        export_requests,
        input_edata,
    )?;
    // /FORCE:UNRESOLVED: names nothing defines, imports or aliases may become absolute zero, which an ARM64 branch reaches through a thunk.
    let force_unresolved = opts.synthetics.force_unresolved && arm64;
    let thunk_names: FxHashSet<&[u8]> =
        if force_unresolved { imports.thunk_syms.iter().map(|s| s.as_slice()).collect() } else { FxHashSet::default() };
    let unresolved = |name: &[u8]| {
        let mut name = name;
        for _ in 0..=symbols.coff_weak_by_source.len() + symbols.alternate_by_source.len() {
            if symbols.defined.contains_key(name) {
                return false;
            }
            if symbols.absolute_names.contains(name) {
                return true;
            }
            let Some(&next) = symbols.coff_weak_by_source.get(name).or_else(|| symbols.alternate_by_source.get(name))
            else {
                break;
            };
            name = next;
        }
        force_unresolved
            && !(symbols.defined.contains_key(name)
                || symbols.alternate_by_source.contains_key(name)
                || symbols.coff_weak_by_source.contains_key(name)
                || symbols.common_place.contains_key(name)
                || thunk_names.contains(name))
    };
    let synthetics = synthetics::plan(
        objects,
        source_imports,
        opts.synthetics,
        (thunk_size, opts.gnu_ld),
        &mut sections,
        (&imports, &exports, opts.entry),
        (force_unresolved || arm64 && !symbols.absolute_names.is_empty())
            .then_some(&unresolved as &dyn Fn(&[u8]) -> bool),
    )?;
    let SectionPlan {
        script_outputs,
        contribution_order: _,
        comdats,
        outsecs,
        out_index,
        placements,
        traditional_import,
        warnings,
        deferred_merges,
    } = sections;
    let symbols::SymbolPlan {
        absolute_names: _,
        directive_aliases,
        alternate_by_source,
        weak_aliases,
        local_weak,
        coff_weak_by_source,
        ctor_list_out,
        dtor_list_out,
        common_place,
        common_out,
        common_spans,
        ..
    } = symbols;
    let imports::ImportPlan {
        forced_symbols,
        forced_imports,
        thunk_syms,
        idata: idata_plan,
        delay: delay_plan,
        mixed_out: _,
    } = imports;
    let bald_pe_write_exports::ExportPlan {
        requests: export_requests,
        edata: edata_plan,
        warnings: export_warnings,
        dropped: dropped_exports,
    } = exports;
    let warnings = [warnings, export_warnings].concat();
    let synthetics::SyntheticPlan {
        thunk_offsets,
        thunk_base,
        text_idx,
        delay_layout,
        idata_section,
        edata_idx,
        debug_plan,
        arm64_range_thunks,
        order,
    } = synthetics;
    Ok(Prepared {
        script_outputs,
        deferred_merges,
        merged: Vec::new(),
        original_sizes: Vec::new(),
        warnings,
        runtime_pseudo_reloc: None,
        comdats,
        gnu_ld: opts.gnu_ld,
        demangle: opts.demangle,
        file_align,
        sect_align,
        arm64,
        i386: opts.validation.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386,
        fixed: opts.fixed,
        thunk_size,
        thunk_offsets,
        outsecs,
        out_index,
        placements,
        traditional_import,
        directive_aliases,
        alternate_by_source,
        weak_aliases,
        local_weak,
        coff_weak_by_source,
        one_hop_alternates: opts.one_hop_alternates,
        ctor_list_out,
        dtor_list_out,
        common_place,
        common_out,
        common_spans,
        forced_symbols,
        forced_imports,
        thunk_syms,
        idata_plan,
        delay_plan,
        delay_layout,
        idata_section,
        export_requests,
        dropped_exports,
        edata_plan,
        thunk_base,
        text_idx,
        edata_idx,
        edata_offset: 0,
        script_reloc: None,
        debug_plan,
        arm64_range_thunks,
        order,
        reserves: Vec::new(),
    })
}
/// Append a linker-generated table to the read-only data section before layout.
pub fn reserve_rdata(prepared: &mut Prepared<'_>, size: u64) -> Result<(OutputSectionId, u64)> {
    let index = if let Some(&index) = prepared.out_index.get(b".rdata".as_slice()) {
        index
    } else {
        let index = OutputSectionId::from_usize_unchecked(prepared.outsecs.len());
        prepared.outsecs.push(OutSec {
            name: b".rdata".to_vec(),
            chars: 0x40000040,
            align: 4,
            size: 0,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
        prepared.out_index.insert(b".rdata", index);
        prepared.order.push(index);
        index
    };
    let section = &mut prepared.outsecs[index.index()];
    let offset =
        bald_arithmetic::checked_align_up(section.size, 4).context("PE read-only table alignment overflows u64")?;
    section.size = offset.checked_add(size).context("PE read-only table size overflows u64")?;
    section.align = section.align.max(4);
    section.has_raw = true;
    section.initialized_size = None;
    Ok((index, offset))
}
/// Zero file-backed BSS merged into code, preserving trap fill in gaps.
pub fn zero_code_storage(file: &mut [u8], objects: &[CoffObject<'_>], prepared: &Prepared<'_>) -> Result<()> {
    use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA};
    let code = |out: OutputSectionId| {
        let section = &prepared.outsecs[out.index()];
        (section.has_raw && section.chars & IMAGE_SCN_CNT_CODE != 0).then_some((section.file_off, section.raw_size()))
    };
    // Scan the many input sections in parallel; few, if any, need a fill.
    let scanned: Vec<Result<Vec<_>>> = (objects.par_iter().zip(&prepared.placements))
        .map(|(object, placements)| {
            let mut ranges = Vec::new();
            for (header, placement) in object.sections.iter().zip(placements) {
                if !placement.dropped
                    && header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
                    && let Some((start, raw)) = code(placement.out)
                {
                    let raw = bald_pe_write_plan::aligned_size(raw, prepared.file_align)?;
                    let size = u64::from(header.size_of_raw_data.max(header.virtual_size));
                    ranges.push((start + placement.off.min(raw), size.min(raw.saturating_sub(placement.off))));
                }
            }
            Ok(ranges)
        })
        .collect();
    let mut ranges = Vec::new();
    for object in scanned {
        ranges.extend(object?);
    }
    if let Some(out) = prepared.common_out
        && prepared.outsecs[prepared.canonical(out).index()].has_raw
    {
        let start = prepared.outsecs[out.index()].file_off;
        let root = &prepared.outsecs[prepared.canonical(out).index()];
        let raw = bald_pe_write_plan::aligned_size(root.raw_size(), prepared.file_align)?
            .saturating_sub(start.saturating_sub(root.file_off));
        for &(offset, size) in &prepared.common_spans {
            ranges.push((
                start.checked_add(offset.min(raw)).context("COMMON zero fill overflows")?,
                size.min(raw.saturating_sub(offset)),
            ));
        }
    }
    for (offset, size) in ranges {
        let size = usize::try_from(size)?;
        let range = bald_pe_write_plan::output_range(file.len(), offset, size, "code zero fill")?;
        file[range].fill(0);
    }
    Ok(())
}
