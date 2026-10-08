use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::{DebugPlan, OutSec, codeview_guid_and_digests};
use bald_pe_write_reloc::arm64_branch_bits;
use bald_pe_write_types::{OutputSectionId, RelocationSite};

use crate::{IdataSection, SyntheticOptions, exports::ExportPlan, imports::ImportPlan};

type RangeThunks = FxHashMap<RelocationSite, (OutputSectionId, u64)>;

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
    sections: &mut SectionPlan<'_>,
    imports: &ImportPlan<'_>,
    exports: &ExportPlan,
) -> Result<SyntheticPlan> {
    let (thunk_base, mut text_idx) = reserve_import_thunks(
        sections,
        &imports.thunk_syms,
        if opts.guard_cf {
            16
        } else if opts.machine == IMAGE_FILE_MACHINE_ARM64 {
            12
        } else {
            6
        },
    );
    let idata_section = add_idata_section(sections, imports);
    let edata_idx = add_edata_section(sections, exports);
    let debug_plan = add_debug_section(objects, source_imports, sections, opts)?;
    let arm64_range_thunks = if opts.machine == IMAGE_FILE_MACHINE_ARM64 {
        reserve_arm64_range_thunks(
            objects,
            sections,
            &mut text_idx,
            opts.section_alignment as u64,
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
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            8,
            imports.delay.size,
            true,
        );
        let (text, text_off) = reserve(
            sections,
            b".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            16,
            imports.delay.text_size,
        );
        // x86 has no table-based unwinding: its resolvers need no records.
        let ((pdata, pdata_off), (xdata, xdata_off)) = if imports.delay.i386 {
            ((data, 0), (data, 0))
        } else {
            (
                reserve(
                    sections,
                    b".pdata",
                    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                    4,
                    imports.delay.dlls.len() as u64 * if imports.delay.arm64 { 8 } else { 12 },
                ),
                reserve(
                    sections,
                    b".xdata",
                    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                    4,
                    8,
                ),
            )
        };
        Some(crate::DelayLayout {
            data,
            text,
            text_off,
            pdata,
            pdata_off,
            xdata,
            xdata_off,
        })
    };
    let order = output_order(&sections.outsecs);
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
    thunk_symbols: &[String],
    thunk_size: u64,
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
    let base = align_up(sections.outsecs[index.index()].size, 16);
    sections.outsecs[index.index()].size = base + thunk_symbols.len() as u64 * thunk_size;
    sections.outsecs[index.index()].has_raw = true;
    (base, text_idx)
}

fn add_idata_section(
    sections: &mut SectionPlan<'_>,
    imports: &ImportPlan<'_>,
) -> Option<IdataSection> {
    if let Some(out) = imports.mixed_out {
        return Some(IdataSection::Mixed(out));
    }
    (imports.idata.size > 0).then(|| {
        IdataSection::Short(add_output_section(
            sections,
            b".idata",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            8,
            imports.idata.size,
            false,
        ))
    })
}

fn add_edata_section(
    sections: &mut SectionPlan<'_>,
    exports: &ExportPlan,
) -> Option<OutputSectionId> {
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
    let build_id_only = opts.pdb_path.is_none() && opts.build_id;
    if opts.pdb_path.is_none() && !build_id_only && ex == 0 {
        return Ok(None);
    }
    let path = opts.pdb_path.unwrap_or("");
    if path.as_bytes().contains(&0) {
        bail!("PDB path contains a NUL byte");
    }
    let name: &'static [u8] = if opts.separate_debug_directory {
        b".cvinfo"
    } else {
        b".rdata"
    };
    let index = match sections.out_index.get(name) {
        Some(&index) => index,
        None => add_output_section(
            sections,
            name,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            4,
            0,
            true,
        ),
    };
    let directory_off = align_up(sections.outsecs[index.index()].size, 4);
    let has_record = opts.pdb_path.is_some() || build_id_only;
    let directory_size = (u32::from(has_record) + u32::from(ex != 0)) * 28;
    let record_off = directory_off + u64::from(directory_size);
    let record_size = if !has_record {
        0
    } else {
        24usize
            .checked_add(path.len())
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
    let (guid, object_digests) = codeview_guid_and_digests(objects, imports);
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
    }))
}

fn reserve_arm64_range_thunks(
    objects: &[CoffObject<'_>],
    sections: &mut SectionPlan<'_>,
    text_idx: &mut Option<OutputSectionId>,
    section_align: u64,
) -> Result<RangeThunks> {
    let mut sites = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        for section_index in 0..object.sections.len() {
            let placement = sections.placements[object_index][section_index];
            if placement.dropped || placement.folded {
                continue;
            }
            for (relocation_index, relocation) in object.relocs(section_index).enumerate() {
                if let Some(bits) = arm64_branch_bits(relocation.rtype) {
                    sites.push((
                        RelocationSite::from_indices_unchecked(
                            object_index,
                            section_index,
                            relocation_index,
                        ),
                        bits,
                    ));
                }
            }
        }
    }

    // Overestimating alignment gaps may reserve unused trap-filled slots;
    // underestimating them could silently wrap a branch.
    let thunk_bytes = (sites.len() as u64)
        .checked_mul(12)
        .context("too many ARM64 range-extension thunks")?;
    let virtual_upper = thunk_bytes
        .checked_add(if text_idx.is_none() { section_align } else { 0 })
        .context("PE virtual image size overflow")?;
    let virtual_upper = sections
        .outsecs
        .iter()
        .try_fold(virtual_upper, |span, section| {
            span.checked_add(section.size)
                .and_then(|value| value.checked_add(section_align.max(section.align)))
                .context("PE virtual image size overflow")
        })?;
    let sites: Vec<_> = sites
        .into_iter()
        .filter(|&(_, bits)| virtual_upper >= (1u64 << (bits - 1)))
        .collect();
    if sites.is_empty() {
        return Ok(FxHashMap::default());
    }

    let thunk_bytes = (sites.len() as u64)
        .checked_mul(12)
        .context("too many ARM64 range-extension thunks")?;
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
    let base = align_up(sections.outsecs[index.index()].size, 4);
    let mut thunks = FxHashMap::default();
    for (slot, (site, _)) in sites.into_iter().enumerate() {
        thunks.insert(site, (index, base + slot as u64 * 12));
    }
    let output = &mut sections.outsecs[index.index()];
    output.size = base
        .checked_add(thunk_bytes)
        .context("ARM64 range-extension thunk size overflow")?;
    output.align = output.align.max(4);
    output.chars |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    output.has_raw = true;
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
    });
    let index = OutputSectionId::from_usize_unchecked(sections.outsecs.len() - 1);
    if index_by_name {
        sections.out_index.insert(name, index);
    }
    index
}

fn output_order(outsecs: &[OutSec]) -> Vec<OutputSectionId> {
    let order_key = |name: &[u8]| match name {
        b".text" => 0,
        b".rdata" | b".edata" | b".cvinfo" => 1,
        b".pdata" | b".xdata" => 2,
        b".bss" => 4,
        name if name.starts_with(b".debug_") => 5,
        _ => 3,
    };
    let mut order: Vec<_> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .filter(|&index| outsecs[index.index()].size > 0)
        .collect();
    order.sort_by_key(|&index| {
        let name = &outsecs[index.index()].name;
        (order_key(name), dwarf_rank(name), index)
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
    section.chars |= chars;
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
    ORDER
        .iter()
        .position(|&known| known == name)
        .unwrap_or(ORDER.len())
}
