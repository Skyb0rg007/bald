use crate::{IdataSection, SyntheticOptions, imports::ImportPlan};
use anyhow::{Context, Result, bail};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use bald_pe_range_thunks::RangeThunks;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_exports::ExportPlan;
use bald_pe_write_plan::{DebugPlan, OutSec, codeview_guid_and_digests};
use bald_pe_write_types::OutputSectionId;
use bstr::BString;
use rustc_hash::FxHashMap;
pub(super) struct SyntheticPlan {
    pub delay_layout: Option<crate::DelayLayout>,
    pub thunk_base: u64,
    pub text_idx: Option<OutputSectionId>,
    pub idata_section: Option<IdataSection>,
    pub edata_idx: Option<OutputSectionId>,
    pub debug_plan: Option<DebugPlan>,
    pub arm64_range_thunks: RangeThunks,
    pub order: Vec<OutputSectionId>,
}
pub(super) fn plan(
    objects: &[CoffObject<'_>],
    source_imports: &[ShortImport],
    opts: SyntheticOptions<'_>,
    thunk_layout: (u64, bool),
    sections: &mut SectionPlan<'_>,
    (imports, exports): (&ImportPlan<'_>, &ExportPlan),
    unresolved: bald_pe_range_thunks::Unresolved<'_>,
) -> Result<SyntheticPlan> {
    let (mut thunk_base, mut text_idx) = reserve_import_thunks(sections, &imports.thunk_syms, thunk_layout, opts);
    let idata_section = add_idata_section(sections, imports, thunk_layout.1);
    let edata_idx = add_edata_section(sections, exports);
    let debug_plan = add_debug_section(objects, source_imports, sections, opts)?;
    let arm64_range_thunks = if opts.machine == IMAGE_FILE_MACHINE_ARM64 {
        reserve_arm64_range_thunks(
            objects,
            sections,
            &mut text_idx,
            (opts.section_alignment as u64, unresolved),
            &mut thunk_base,
        )?
    } else {
        FxHashMap::default()
    };
    let delay_layout = if imports.delay.size == 0 {
        None
    } else {
        let data = add_output_section(
            sections,
            b".didat",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            8,
            imports.delay.size,
            true,
        );
        let (writable, writable_off) = reserve(
            sections,
            b".data",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            8,
            imports.delay.writable_size,
        );
        let (text, text_off) = reserve(
            sections,
            b".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            if imports.delay.arm64 { 4 } else { 1 },
            imports.delay.text_size,
        );
        // x86 has no table-based unwinding: its resolvers need no records.
        let ((pdata, pdata_off), (xdata, xdata_off)) = if imports.delay.i386 || imports.delay.arm64 {
            ((data, 0), (data, 0))
        } else {
            (
                reserve(
                    sections,
                    b".pdata",
                    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                    4,
                    imports.delay.dlls.len() as u64 * 12,
                ),
                reserve(sections, b".xdata", IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, 4, 8),
            )
        };
        Some(crate::DelayLayout { data, writable, writable_off, text, text_off, pdata, pdata_off, xdata, xdata_off })
    };
    let mut order = output_order_with_text(&sections.outsecs, text_idx);
    // lld-link puts listed sections first, in file order, then the unlisted ones.
    if !opts.section_layout.is_empty() {
        let rank = |id: &OutputSectionId| {
            let name = &sections.outsecs[id.index()].name;
            (opts.section_layout.iter()).position(|listed| listed == name).unwrap_or(usize::MAX)
        };
        order.sort_by_key(rank);
    }
    Ok(SyntheticPlan {
        delay_layout,
        thunk_base,
        text_idx,
        idata_section,
        edata_idx,
        debug_plan,
        arm64_range_thunks,
        order,
    })
}
fn reserve_import_thunks(
    sections: &mut SectionPlan<'_>,
    thunk_symbols: &[BString],
    (thunk_size, gnu_ld): (u64, bool),
    opts: SyntheticOptions<'_>,
) -> (u64, Option<OutputSectionId>) {
    let mut text_idx = sections.out_index.get(b".text".as_slice()).copied();
    if thunk_symbols.is_empty() {
        return (0, text_idx);
    }
    let index = *text_idx.get_or_insert_with(|| {
        add_output_section(
            sections,
            b".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            16,
            0,
            true,
        )
    });
    let padding = u64::from(opts.function_pad_min);
    let alignment = if gnu_ld || opts.guard_cf || opts.machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64 {
        16
    } else if opts.machine == IMAGE_FILE_MACHINE_ARM64 {
        4
    } else {
        1
    };
    let base = align_up(sections.outsecs[index.index()].size + padding, alignment);
    let tail = if gnu_ld {
        thunk_size
    } else if opts.machine == IMAGE_FILE_MACHINE_ARM64 {
        12
    } else {
        6
    };
    sections.outsecs[index.index()].size = base + (thunk_symbols.len() as u64 - 1) * thunk_size + tail;
    sections.outsecs[index.index()].has_raw = true;
    sections.outsecs[index.index()].initialized_size = None;
    (base, text_idx)
}
fn add_idata_section(sections: &mut SectionPlan<'_>, imports: &ImportPlan<'_>, gnu: bool) -> Option<IdataSection> {
    if let Some(out) = imports.mixed_out {
        return Some(IdataSection::Mixed(out));
    }
    (imports.idata.size > 0).then(|| {
        IdataSection::Short(add_output_section(
            sections,
            b".idata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            if gnu { 8 } else { 4 },
            imports.idata.size,
            false,
        ))
    })
}
fn add_edata_section(sections: &mut SectionPlan<'_>, exports: &ExportPlan) -> Option<OutputSectionId> {
    exports.edata.as_ref().map(|edata| {
        add_output_section(
            sections,
            b".edata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            4,
            edata.size,
            false,
        )
    })
}
fn add_debug_section(
    objects: &[CoffObject<'_>],
    imports: &[ShortImport],
    sections: &mut SectionPlan<'_>,
    opts: SyntheticOptions<'_>,
) -> Result<Option<DebugPlan>> {
    let ex = opts.ex_dll_characteristics;
    let unsigned_record = opts.pdb_path.is_none() && !opts.build_id && opts.debug_record;
    let build_id_only = opts.pdb_path.is_none() && opts.build_id || unsigned_record;
    if opts.pdb_path.is_none() && !build_id_only && ex == 0 && !opts.repro {
        return Ok(None);
    }
    let path = opts.pdb_path.unwrap_or("");
    let native_path = bald_input_file_name::decode(path);
    if native_path.contains(&0) {
        bail!("PDB path contains a NUL byte");
    }
    let name: &'static [u8] = if opts.separate_debug_directory {
        b".cvinfo"
    } else if opts.gnu_debug_directory {
        b".buildid"
    } else {
        b".rdata"
    };
    let index = match sections.out_index.get(name) {
        Some(&index) => index,
        None => add_output_section(sections, name, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, 4, 0, true),
    };
    let directory_off = align_up(sections.outsecs[index.index()].size, 4);
    let has_record = opts.pdb_path.is_some() || build_id_only;
    let directory_size = (u32::from(has_record) + u32::from(ex != 0) + u32::from(opts.repro)) * 28;
    let record_off = directory_off + u64::from(directory_size);
    let record_size = if !has_record {
        0
    } else {
        24usize
            .checked_add(native_path.len())
            .and_then(|size| size.checked_add(1))
            .and_then(|size| u32::try_from(size).ok())
            .context("PDB path is too long for a CodeView record")?
    };
    let cet_off = (ex != 0).then(|| align_up(record_off + u64::from(record_size), 4));
    let output = &mut sections.outsecs[index.index()];
    output.chars |= IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    output.align = output.align.max(4);
    output.size = cet_off.map_or(record_off + u64::from(record_size), |off| off + 4);
    output.has_raw = true;
    output.initialized_size = None;
    let (hashed, object_digests) = codeview_guid_and_digests(objects, imports);
    let guid = opts.build_id_guid.unwrap_or(hashed);
    Ok(Some(DebugPlan {
        directory_size,
        cet_off,
        timestamp: opts.timestamp,
        out: index,
        directory_off,
        record_off,
        record_size,
        guid,
        object_digests,
        pdb_path: path.to_owned(),
        ex_characteristics: ex,
        build_id_only,
        unsigned_record,
    }))
}
fn reserve_arm64_range_thunks(
    objects: &[CoffObject<'_>],
    sections: &mut SectionPlan<'_>,
    text_idx: &mut Option<OutputSectionId>,
    (section_align, unresolved): (u64, bald_pe_range_thunks::Unresolved<'_>),
    thunk_base: &mut u64,
) -> Result<RangeThunks> {
    let extra = if text_idx.is_none() { section_align } else { 0 };
    let sites = bald_pe_range_thunks::sites(objects, sections, extra, section_align, unresolved)?;
    if sites.is_empty() {
        return Ok(FxHashMap::default());
    }
    let index = *text_idx.get_or_insert_with(|| {
        add_output_section(
            sections,
            b".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            4,
            0,
            true,
        )
    });
    let thunks = bald_pe_range_thunks::place(objects, sections, index, sites, thunk_base)?;
    let output = &mut sections.outsecs[index.index()];
    output.align = output.align.max(4);
    output.chars |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    output.has_raw = true;
    output.initialized_size = None;
    Ok(thunks)
}
fn add_output_section(
    sections: &mut SectionPlan<'_>,
    name: &'static [u8],
    chars: u32,
    align: u64,
    size: u64,
    index_by_name: bool,
) -> OutputSectionId {
    sections.outsecs.push(OutSec {
        name: name.to_vec(),
        chars,
        align,
        size,
        rva: 0,
        file_off: 0,
        has_raw: true,
        initialized_size: None,
    });
    let index = OutputSectionId::from_usize_unchecked(sections.outsecs.len() - 1);
    if index_by_name {
        sections.out_index.insert(name, index);
    }
    index
}
pub fn output_order(outsecs: &[OutSec]) -> Vec<OutputSectionId> {
    output_order_with_text(outsecs, None)
}

/// GNU's built-in PE script orders the standard output sections explicitly.
/// Reorder the existing list so merged or empty sections remain excluded.
pub fn order_gnu_sections(outsecs: &[OutSec], order: &mut [OutputSectionId]) {
    order.sort_by_key(|&index| {
        let section = &outsecs[index.index()];
        let name = section.name.as_slice();
        let (rank, orphan) = match name {
            b".text" => (0, false),
            b".data" => (1, false),
            b".rdata" | b".eh_frame" | b".cvinfo" | b".buildid" => (2, false),
            b".pdata" => (3, false),
            b".xdata" => (4, false),
            b".bss" => (5, false),
            b".edata" => (6, false),
            b".idata" => (7, false),
            b".CRT" => (8, false),
            b".tls" => (9, false),
            b".rsrc" => (10, false),
            b".reloc" => (11, false),
            name if name.starts_with(b".debug_") => (12, false),
            _ if section.chars & IMAGE_SCN_MEM_EXECUTE != 0 => (0, true),
            _ if section.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 => (5, true),
            _ if section.chars & IMAGE_SCN_MEM_WRITE != 0 => (1, true),
            _ => (2, true),
        };
        (rank, orphan, dwarf_rank(name), index)
    });
}

pub fn output_order_with_text(outsecs: &[OutSec], text: Option<OutputSectionId>) -> Vec<OutputSectionId> {
    // A rename preserves textSec's position; a merge's shadow .text uses destination order.
    let renamed_text = text
        .filter(|id| outsecs[id.index()].name != b".text")
        .filter(|_| !outsecs.iter().any(|section| section.name == b".text"));
    let order_key = |name: &[u8]| match name {
        b".text" => 0,
        b".bss" => 1,
        b".rdata" | b".cvinfo" => 2,
        b".buildid" => 3,
        b".data" => 4,
        b".pdata" => 5,
        b".idata" => 6,
        b".edata" => 7,
        b".didat" => 8,
        b".rsrc" => 9,
        b".reloc" => 10,
        b".ctors" => 11,
        b".dtors" => 12,
        _ => 13,
    };
    let mut order: Vec<_> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .filter(|&index| outsecs[index.index()].size > 0)
        .collect();
    order.sort_by_key(|&index| {
        let section = &outsecs[index.index()];
        let name = &section.name;
        (
            section.chars & IMAGE_SCN_MEM_DISCARDABLE != 0,
            name.as_slice() == b".rsrc",
            if renamed_text == Some(index) {
                0
            } else {
                let rank = order_key(name);
                if rank < 13
                    && bald_pe_section_plan::attributes::standard_characteristics(name)
                        .is_some_and(|chars| chars != section.chars & bald_coff_types::OUTPUT_CHARACTERISTICS_MASK)
                {
                    13
                } else {
                    rank
                }
            },
            name.as_slice(),
            index,
        )
    });
    order
}

fn reserve(
    sections: &mut SectionPlan<'_>,
    name: &'static [u8],
    chars: u32,
    align: u64,
    size: u64,
) -> (OutputSectionId, u64) {
    let index = sections
        .out_index
        .get(name)
        .copied()
        .unwrap_or_else(|| add_output_section(sections, name, chars, align, 0, true));
    let section = &mut sections.outsecs[index.index()];
    let offset = align_up(section.size, align);
    section.size = offset + size;
    section.align = section.align.max(align);
    section.has_raw = true;
    section.initialized_size = None;
    // An ordinary /MERGE can already have redirected this name. Reserving
    // synthetic storage must keep the destination's explicit permissions,
    // just as moving the ordinary contributions did.
    if section.name == name {
        section.chars |= chars;
    }
    (index, offset)
}

/// GNU ld's PE script order for the DWARF sections it names.
fn dwarf_rank(name: &[u8]) -> usize {
    const ORDER: &[&[u8]] = &[
        b".debug_aranges",
        b".debug_pubnames",
        b".debug_info",
        b".debug_abbrev",
        b".debug_line",
        b".debug_frame",
        b".debug_str",
        b".debug_loc",
        b".debug_macinfo",
        b".debug_weaknames",
        b".debug_funcnames",
        b".debug_typenames",
        b".debug_varnames",
        b".debug_pubtypes",
        b".debug_ranges",
        b".debug_types",
        b".debug_addr",
        b".debug_line_str",
        b".debug_loclists",
        b".debug_macro",
        b".debug_names",
        b".debug_rnglists",
        b".debug_str_offsets",
        b".debug_sup",
        b".debug_gdb_scripts",
    ];
    ORDER.iter().position(|&known| known == name).unwrap_or(ORDER.len())
}
