//! Built-in and scripted output address assignment.
mod insert;
mod paged;
use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_args_elf::Magic;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_layout_assign_state::PreparedScript;
use bald_layout_builtin_reuse::unpaged;
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Placement, Segment, SegmentRules};
use bald_layout_script_order::Plan;
use bald_layout_script_output::data_writes;
use bald_layout_script_pass as script;
use bald_layout_script_state::{ObjSym, ScriptLayoutInputs, ScriptSymbols};
use bald_layout_script_types::{ScriptDataSite, ScriptDot, ScriptWrite};
use bald_resolve_types::Resolution;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
pub struct AddressInputs<'a, 'opts, 'link> {
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub rosegment: bool,
    pub execute_only: bool,
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub script: Option<&'opts Sections>,
    pub early_defined: Option<&'opts Vec<bald_script_early::Defined>>,
    pub section_start: &'opts [(String, u64)],
    pub control: &'opts LayoutControl,
    pub magic: Magic,
    pub now: bool,
    pub resolution: &'a Resolution<'link>,
    pub order: &'a [OutputSectionId],
    pub script_dots: &'a [ScriptDot],
    pub script_plans: &'a [bald_layout_script_types::ScriptSecPlan],
    pub script_objsyms: &'a FxHashMap<Vec<u8>, ObjSym>,
    pub base: u64,
    pub page: u64,
    pub headers_size: u64,
    pub headerless: bool,
    pub arch: Arch,
    pub separate: SeparateCode,
    pub headers_apart: bool,
    pub ld_relro: bool,
    pub relro_enabled: bool,
}
pub struct AssignedAddresses {
    pub headers_addr: Option<u64>,
    pub adjusted_phnum: Option<u64>,
    pub unused_phdrs: u64,
    pub segments: Vec<Segment>,
    pub vaddr: u64,
    pub file_data_end: u64,
    pub block_bases: bald_layout_script_types::BlockBases,
    pub script: PreparedScript,
    pub script_syms: FxHashMap<Vec<u8>, u64>,
    pub script_sym_sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub relro_addr: u64,
    pub relro_offset: u64,
    pub relro_size: u64,
}
pub fn assign_addresses(
    inputs: AddressInputs<'_, '_, '_>,
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    mut segments: Vec<Segment>,
    script_plan: Option<Plan>,
    mut script_data: Vec<ScriptDataSite>,
    mut script_fills: Vec<ScriptWrite>,
) -> Result<AssignedAddresses> {
    let overwrite = inputs.script.and_then(|script| {
        bald_script_inserts::overwrite_reflow(script, || insert::reflow_needed(script, inputs.script_plans, outsecs))
    });
    let inputs = AddressInputs { script: overwrite.as_ref().or(inputs.script), ..inputs };
    if script_plan.is_none()
        && inputs.script.is_some_and(|script| {
            script.insert().is_some_and(|_| !script.default_precedes)
                && (!script.phdrs().is_empty() || insert::reflow_needed(script, inputs.script_plans, outsecs))
        })
    {
        return insert::assign(inputs, outsecs, placements, segments, script_data, script_fills);
    }
    let AddressInputs {
        diagnostics: _,
        rosegment: _,
        execute_only: _,
        reuse,
        script,
        early_defined,
        section_start,
        control,
        magic,
        now,
        resolution,
        order,
        script_dots,
        script_plans,
        script_objsyms,
        base,
        page,
        headers_size,
        headerless,
        arch,
        separate,
        headers_apart,
        ld_relro,
        relro_enabled,
    } = inputs;
    let big_endian = arch.big_endian();
    let (inputs_base, mut base) = (base, base);
    let (mut vaddr, mut off) = if headerless {
        (base, align_up(headers_size, page))
    } else {
        (
            base.checked_add(headers_size).ok_or_else(|| {
                bald_error::invalid_invocation("image base plus ELF headers overflows the address space")
            })?,
            headers_size,
        )
    };
    let mut relro_start = None;
    let mut relro_end = 0;
    let mut prepared_script = PreparedScript::default();
    let mut script_relro = None;
    let mut block_bases = Default::default();
    let mut replay_objects = None;
    let mut empty = bald_layout_script_empty::EmptySections::default();
    let mut adjusted_phnum = None;
    let (script_syms, script_sym_sections) = if let Some(plan) = script_plan {
        prepared_script.type_choices = plan.replayed.type_choices;
        empty = plan.replayed.empty;
        segments = plan.segments;
        let headers = |s: &&Segment| s.offset == 0 && s.filesz >= headers_size;
        base = (segments.iter().find(headers).filter(|_| !headerless)).map_or(base, |s| s.vaddr);
        off = plan.file_off;
        vaddr = plan.image_end;
        prepared_script.script_phdrs = plan.phdrs;
        prepared_script.script_regions = plan.regions;
        prepared_script.assertion_failure = plan.assertion_failure;
        script_relro = plan.relro;
        script_data = plan.replayed.data;
        script_fills = plan.replayed.fills;
        block_bases = plan.replayed.bases;
        (plan.symbols, plan.symbol_sections)
    } else {
        let default_layout = script.is_none_or(|script| script.default_precedes);
        let regroup =
            !control.ld_lld && default_layout && !headerless && magic != Magic::Normal && !section_start.is_empty();
        let original = regroup.then(|| segments.iter().map(|s| (s.first, s.last, s.flags)).collect::<Vec<_>>());
        let recount = (!control.ld_lld
            && default_layout
            && magic == Magic::Normal
            && !headerless
            && !headers_apart
            && (!section_start.is_empty() || control.rodata_segment.is_some() || control.ldata_segment.is_some()))
        .then(|| paged::Headers::new(&segments, outsecs, order, arch, headers_size))
        .flatten();
        let original_count = segments.len();
        let mut current_headers = headers_size;
        if regroup {
            current_headers -= original_count.saturating_sub(1) as u64 * bald_layout_placement::phdr_size(arch);
            vaddr = base.checked_add(current_headers).ok_or_else(|| anyhow::anyhow!("unpaged headers overflow"))?;
            off = current_headers;
        }
        for attempt in 0..original_count.saturating_add(2) {
            let gap_headers = bald_layout_builtin_reuse::gaps::layout(
                BuiltinLayout {
                    outsecs,
                    order,
                    segments: &mut segments,
                    section_start,
                    control,
                    arch,
                    magic,
                    now,
                    got_plt_header: arch.got_plt_reserved() * arch.word_size(),
                    script_addresses: None,
                    scriptless: default_layout || script.is_some_and(|sc| sc.insert().is_some()),
                    gnu_insert: script
                        .filter(|s| !s.lld && !s.default_precedes && s.insert().is_some_and(|i| !i.section.is_empty())),
                    base: &mut base,
                    page,
                    bss_word: if control.ld_lld || !default_layout && script.is_some_and(|s| s.insert().is_none()) {
                        0
                    } else {
                        arch.word_size()
                    },
                    relro_enabled,
                    headerless,
                    separate,
                    headers_apart,
                    ld_relro,
                    vaddr: &mut vaddr,
                    off: &mut off,
                    relro_start: &mut relro_start,
                    relro_end: &mut relro_end,
                    relro_pin: None,
                },
                reuse,
            )?;
            if let Some((count, headers)) = gap_headers {
                adjusted_phnum = Some(count);
                current_headers = headers;
            }
            let (next, planned_headers) = if let Some(original) = &original {
                let next = unpaged::groups(original, outsecs, order, page, section_start);
                let count = (headers_size - bald_layout_placement::ehdr_size(arch))
                    / bald_layout_placement::phdr_size(arch)
                    - original_count as u64
                    + next.len() as u64;
                let planned_headers =
                    bald_layout_placement::ehdr_size(arch) + count * bald_layout_placement::phdr_size(arch);
                adjusted_phnum = Some(count);
                if unpaged::same(&segments, &next) && current_headers == planned_headers {
                    break;
                }
                (next, planned_headers)
            } else if let Some(recount) = &recount {
                bald_layout_segments::omit_empty_loads(&mut segments, outsecs, order, &mut off, current_headers);
                let (count, planned_headers) = recount.settled(segments.len());
                adjusted_phnum = Some(count);
                if current_headers == planned_headers {
                    break;
                }
                (recount.restart(outsecs), planned_headers)
            } else {
                break;
            };
            anyhow::ensure!(attempt <= original_count, "LOAD header planning did not converge");
            current_headers = planned_headers;
            segments = next;
            base = inputs_base;
            vaddr = base.checked_add(planned_headers).ok_or_else(|| anyhow::anyhow!("unpaged headers overflow"))?;
            off = planned_headers;
            relro_start = None;
            relro_end = 0;
        }
        if !control.ld_lld && default_layout {
            bald_layout_segments::omit_empty_loads(&mut segments, outsecs, order, &mut off, current_headers);
            if !section_start.is_empty() {
                bald_layout_default_queries::place_empty_starts(outsecs, section_start);
            }
        }
        match script {
            Some(sc) => {
                bald_layout_default_queries::finish_empty(
                    outsecs,
                    order,
                    (arch, page, control.script_separate_code(arch)),
                    magic,
                );
                let settled = script::symbols(
                    arch,
                    ScriptLayoutInputs {
                        sections: sc,
                        early_defined,
                        order,
                        script_dots,
                        object_symbols: script_objsyms,
                        provided_symbols: &bald_layout_script_imports::provided(sc, resolution, early_defined),
                        base,
                        page,
                        segments: SegmentRules::gnu(control.script_separate_code(arch)),
                        headerless,
                        load_headers: false,
                        always_made: &[],
                    },
                    outsecs,
                    placements,
                    headers_size,
                    script_plans,
                    script::SymbolReplay { reuse, defer_assertions: false, geometry: None },
                )?;
                let replayed = settled.replayed;
                prepared_script.type_choices = replayed.type_choices;
                empty = replayed.empty;
                replay_objects = settled.objects;
                script_data.retain(|site| !settled.replayed_sections.contains(&site.section));
                script_fills.retain(|fill| !settled.replayed_sections.contains(&fill.out_sec));
                script_data.extend(replayed.data);
                script_fills.extend(replayed.fills);
                block_bases.commons = replayed.bases.commons;
                block_bases.merged.extend(replayed.bases.merged);
                settled.symbols
            }
            None => Default::default(),
        }
    };
    if let Some(sc) = script {
        let data = script_fills.len();
        script_fills.extend(data_writes(
            sc,
            outsecs,
            ScriptSymbols { values: &script_syms, sections: &script_sym_sections },
            replay_objects.as_ref().unwrap_or(script_objsyms),
            &script_data,
            (page, if headerless { 0 } else { headers_size }, &empty),
        )?);
        for write in script_fills[data..].iter_mut().filter(|_| big_endian) {
            write.pattern.reverse();
        }
    }
    if script_relro.is_none()
        && control.ld_lld
        && relro_enabled
        && let Some(script) = script.filter(|script| script.insert().is_some() && !script.default_precedes)
    {
        script_relro = bald_layout_script_output::pass::insert_relro_region(
            &segments,
            outsecs,
            bald_layout_script_segments::insert_relro(outsecs, order, script, now, page),
            (relro_start, relro_end),
            page,
            (relro_enabled, true),
        );
    }
    let (relro_addr, relro_size) = match (script_relro, relro_start) {
        (Some(region), _) if relro_enabled => region,
        (Some(_), _) => (0, 0),
        (None, Some(start)) if relro_enabled => (start, align_up(relro_end, page) - start),
        (None, _) => (0, 0),
    };
    let relro_offset = outsecs
        .iter()
        .find(|section| {
            section.flags & SHF_ALLOC != 0
                && !section.is_nobits()
                && section.addr <= relro_addr
                && relro_addr < section.addr + section.size
        })
        .map(|section| section.offset + (relro_addr - section.addr))
        .unwrap_or(FileOffset::new(relro_addr.saturating_sub(base)));
    bald_layout_unloaded::lay_out(outsecs, order, &mut off);
    bald_layout_bin_names::refresh_metadata_offsets(script_plans, outsecs);
    Ok(AssignedAddresses {
        headers_addr: (base != inputs_base).then_some(base),
        adjusted_phnum,
        unused_phdrs: 0,
        segments,
        vaddr,
        file_data_end: off,
        block_bases,
        script: PreparedScript { script_writes: script_fills, ..prepared_script },
        script_syms,
        script_sym_sections,
        relro_addr,
        relro_offset: relro_offset.get(),
        relro_size,
    })
}
