//! Replay INSERT geometry until addresses, ranges and header reservations agree.
use crate::{AddressInputs, AssignedAddresses};
use anyhow::{Context, Result};
use bald_address_domains::FileOffset;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_layout_assign_state::PreparedScript;
use bald_layout_builtin_segments::{BuiltinLayout, has_insert_relro, has_relro};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{LldSegments, Paging, Placement, Segment, SegmentRules, ehdr_size, phdr_size};
use bald_layout_script_output::data_writes;
use bald_layout_script_pass::InsertSymbols;
use bald_layout_script_state::{ScriptLayoutInputs, ScriptSymbols};
use bald_layout_script_types::{ScriptDataSite, ScriptItem, ScriptWrite};
use bald_script_symbol_types::snapshots::Region;
fn split_addresses(
    segments: &mut Vec<Segment>,
    order: &[OutputSectionId],
    outputs: &[OutputSection],
    addresses: &[Option<u64>],
    script: &bald_script_sections::Sections,
) {
    let old = std::mem::take(segments);
    for segment in old {
        let mut first = segment.first;
        for end in segment.first..=segment.last {
            if end == segment.last
                || addresses[order[end + 1].index()].is_some()
                    && outputs[order[end + 1]]
                        .script_index()
                        .is_some_and(|ci| !bald_script_inserts::relative_address(script, ci))
            {
                segments.push(Segment {
                    first,
                    last: end,
                    flags: order[first..=end].iter().fold(0, |flags, id| flags | outputs[*id].perm()),
                    vaddr: 0,
                    paddr: 0,
                    offset: 0,
                    filesz: 0,
                    memsz: 0,
                    align: 0,
                });
                first = end + 1;
            }
        }
    }
}
pub(super) fn assign(
    input: AddressInputs<'_, '_, '_>,
    outputs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    initial_segments: Vec<Segment>,
    mut data: Vec<ScriptDataSite>,
    mut fills: Vec<ScriptWrite>,
) -> Result<AssignedAddresses> {
    let script = input.script.expect("INSERT reflow has a script");
    let provided = bald_layout_script_imports::provided(script, input.resolution, input.early_defined);
    let geometry = bald_layout_script_pass::prepare_replay(
        (input.arch, input.magic == bald_args_elf::Magic::OMagic),
        script,
        outputs,
        input.script_plans,
        placements,
    )?;
    // Backwards RELRO packing must not move any body ALIGN past the
    // packed end. Keep the ELF alignment unchanged outside that projection.
    let packing_alignments: Vec<_> = input
        .script_plans
        .iter()
        .filter_map(|plan| {
            if script.lld
                || !input.relro_enabled
                || !has_insert_relro(script, outputs, &[plan.out_sec], (input.now, input.arch))
                || outputs[plan.out_sec]
                    .script_index()
                    .is_some_and(|ci| !bald_script_inserts::relative_address(script, ci))
                || plan.items.iter().all(ScriptItem::alignment_only)
            {
                return None;
            }
            let mut alignment = outputs[plan.out_sec].align;
            for item in &plan.items {
                match item {
                    bald_layout_script_types::ScriptItem::Align(n) if n.is_power_of_two() && *n <= input.page => {
                        alignment = alignment.max(*n);
                    }
                    bald_layout_script_types::ScriptItem::Align(_)
                    | bald_layout_script_types::ScriptItem::SetDot { .. } => break,
                    _ => {}
                }
            }
            (alignment > outputs[plan.out_sec].align).then_some((plan.out_sec, outputs[plan.out_sec].align, alignment))
        })
        .collect();
    let bss = (!script.lld)
        .then(|| outputs.iter().position(|s| s.name.as_ref() == b".bss" && s.script_index().is_none()))
        .flatten();
    let bss_size = bss.map_or(0, |i| outputs[i].size);
    let mut addresses = vec![None; outputs.len()];
    let mut headers = input.headers_size;
    let mut extra_headers = None;
    let mut previous = None;
    let mut previous_headers = None;
    let mut reserve_headers = false;
    for _ in 0..16 {
        if let Some(i) = bss {
            outputs[i].size = bss_size;
        }
        let (mut segments, _) = bald_layout_segments::build_load_segments(
            input.diagnostics,
            outputs,
            input.order,
            (input.magic, input.arch, input.headerless),
            input.rosegment,
            input.page,
            input.section_start,
            (input.execute_only, script.lld, input.control.xosegment),
            (false, (!script.lld).then_some(script), false, input.base),
        );
        split_addresses(&mut segments, input.order, outputs, &addresses, script);
        let (mut base, mut vaddr, mut off) = (
            input.base,
            if input.headerless {
                input.base
            } else {
                input.base.checked_add(headers).context("INSERT headers overflow the address space")?
            },
            if input.headerless { align_up(headers, input.page) } else { headers },
        );
        let (mut relro_start, mut relro_end) = (None, 0);
        let headers_apart = input.headers_apart
            && segments
                .first()
                .is_some_and(|s| outputs[input.order[s.first]].flags & bald_elf_types::SHF_EXECINSTR != 0);
        for &(id, _, alignment) in &packing_alignments {
            outputs[id].align = alignment;
        }
        bald_layout_builtin_reuse::layout(
            BuiltinLayout {
                outsecs: outputs,
                order: input.order,
                segments: &mut segments,
                section_start: input.section_start,
                control: input.control,
                arch: input.arch,
                magic: input.magic,
                now: input.now,
                got_plt_header: input.arch.got_plt_reserved() * input.arch.word_size(),
                script_addresses: Some(&addresses),
                scriptless: script.lld,
                gnu_insert: (!script.lld).then_some(script),
                base: &mut base,
                page: input.page,
                bss_word: if script.lld { 0 } else { input.arch.word_size() },
                relro_enabled: input.relro_enabled,
                headerless: input.headerless,
                separate: input.separate,
                headers_apart,
                ld_relro: input.ld_relro,
                vaddr: &mut vaddr,
                off: &mut off,
                relro_start: &mut relro_start,
                relro_end: &mut relro_end,
            },
            input.reuse,
        )?;
        for &(id, alignment, _) in &packing_alignments {
            outputs[id].align = alignment;
        }
        let extras = match extra_headers {
            Some(extras) => extras,
            None => {
                let initial = (input.headers_size - ehdr_size(input.arch)) / phdr_size(input.arch);
                let planned_relro = input.relro_enabled
                    && if script.lld {
                        has_relro(outputs, input.order, input.now, (true, Some(script), input.arch))
                    } else {
                        has_insert_relro(script, outputs, input.order, (input.now, input.arch))
                            && !bald_layout_builtin_segments::insert_data_prefix(
                                script,
                                outputs,
                                input.order,
                                &segments,
                            )
                    };
                let extras = initial
                    .checked_sub(
                        initial_segments.len() as u64 + u64::from(planned_relro) + u64::from(input.headers_apart),
                    )
                    .context("INSERT LOAD count exceeds its initial header reservation")?;
                extra_headers = Some(extras);
                extras
            }
        };
        let rules = SegmentRules {
            separate_code: input.control.script_separate_code(input.arch),
            lld: LldSegments::when(script.lld, input.rosegment, input.relro_enabled.then_some(input.now)),
            paging: Paging::of(
                input.magic == bald_args_elf::Magic::NMagic,
                input.magic == bald_args_elf::Magic::OMagic,
            ),
        };
        if let Some(i) = bss {
            outputs[i].size = bss_size;
        }
        let builtin_addresses: Vec<_> = outputs.iter().map(|output| output.addr).collect();
        bald_layout_default_queries::finish_empty(
            outputs,
            input.order,
            (input.arch, input.page, input.control.script_separate_code(input.arch)),
            input.magic,
        );
        let settled = bald_layout_script_pass::symbols(
            input.arch,
            ScriptLayoutInputs {
                sections: script,
                early_defined: input.early_defined,
                order: input.order,
                script_dots: input.script_dots,
                object_symbols: input.script_objsyms,
                provided_symbols: &provided,
                base,
                page: input.page,
                segments: rules,
                headerless: input.headerless,
                load_headers: !input.headerless,
                always_made: &[],
            },
            outputs,
            placements,
            headers,
            input.script_plans,
            bald_layout_script_pass::SymbolReplay {
                reuse: input.reuse,
                defer_assertions: true,
                geometry: Some(&geometry),
            },
        )?;
        let regions: Vec<_> = settled
            .regions
            .iter()
            .map(|region| Region {
                name: region.name.clone(),
                origin: region.origin,
                length: region.length,
                cursor: region.origin.saturating_add(region.used),
            })
            .collect();
        let physical = bald_layout_script_phdr::bases::load_addresses(
            script,
            outputs,
            bald_layout_script_state::ScriptSymbols { values: &settled.symbols.0, sections: &settled.symbols.1 },
            input.script_objsyms,
            headers,
            input.page,
            input.arch,
        )?;
        let laid = bald_layout_script_segments::layout(
            outputs,
            input.order,
            headers,
            base,
            bald_layout_script_segments::SegmentPolicy {
                anchors: &[],
                header_reserve: (0, 0),
                physical: &physical,
                headerless: input.headerless,
                page: input.page,
                rules,
                load_headers: !input.headerless,
                script,
                regions: &regions,
                assigned_regions: &settled.assigned_regions,
                relro_padding: None,
            },
        )?;
        for plan in input.script_plans {
            for item in &plan.items {
                if let bald_layout_script_types::ScriptItem::Synthetic { name } = item
                    && let Some(id) =
                        geometry.linker_made.iter().find(|made| made.name == *name).and_then(|made| made.id)
                    && id != plan.out_sec
                {
                    outputs[id].offset = outputs[plan.out_sec].offset + (outputs[id].addr - outputs[plan.out_sec].addr);
                }
            }
        }
        let effective_relro = bald_layout_script_output::pass::insert_relro_region(
            &laid.segments,
            laid.relro,
            (relro_start, relro_end),
            input.page,
            (input.relro_enabled, script.lld),
        );
        let declared = if script.phdrs().is_empty() {
            None
        } else {
            let (headers, warnings) =
                bald_layout_script_phdr::declared_phdrs(&bald_layout_script_phdr::DeclaredPhdrInputs {
                    anchors: &[],
                    sections: script,
                    output_sections: outputs,
                    order: input.order,
                    load_segments: &laid.segments,
                    symbols: ScriptSymbols { values: &settled.symbols.0, sections: &settled.symbols.1 },
                    object_symbols: input.script_objsyms,
                    headers_size: headers,
                    page_size: input.page,
                    arch: input.arch,
                    lld: script.lld,
                    relro: effective_relro,
                })?;
            for warning in warnings {
                script.lazy_warnings.push_once(warning);
            }
            Some(headers)
        };
        let phnum = declared
            .as_ref()
            .map_or(extras + laid.segments.len() as u64 + u64::from(effective_relro.is_some()), |headers| {
                headers.len() as u64
            });
        bald_layout_segments::validate_elf_program_header_count(phnum)?;
        let next_headers = ehdr_size(input.arch) + phnum * phdr_size(input.arch);
        let cursor_owned = cursor_owners(script, outputs, input.order);
        let next_addresses: Vec<_> = outputs
            .iter()
            .enumerate()
            .map(|(index, section)| {
                if section.script_index().is_none() {
                    return cursor_owned[index].then_some(section.addr);
                }
                (addresses[index].is_some()
                    || builtin_addresses[index] != section.addr
                    || section.script_index().is_some_and(|command| {
                        script.command_owns_address(command) || bald_script_inserts::dot_owns_address(script, command)
                    }))
                .then_some(section.addr)
            })
            .collect();
        // A header-count cycle needs reserved PT_NULL slots: changing the
        // table size would otherwise keep crossing the same LOAD boundary.
        reserve_headers |= previous_headers == Some(next_headers) && next_headers != headers;
        let next_headers = if reserve_headers { next_headers.max(headers) } else { next_headers };
        let next_geometry: Vec<_> = outputs.iter().map(|s| (s.addr, s.lma, s.size)).collect();
        if previous.as_ref() == Some(&next_geometry) && next_headers == headers && next_addresses == addresses {
            settled.check_assertions()?;
            let InsertSymbols {
                symbols: (symbols, symbol_sections),
                replayed,
                replayed_sections,
                objects,
                regions,
                ..
            } = settled;
            data.retain(|site| !replayed_sections.contains(&site.section));
            fills.retain(|fill| !replayed_sections.contains(&fill.out_sec));
            data.extend(replayed.data);
            fills.extend(replayed.fills);
            let start = fills.len();
            fills.extend(data_writes(
                script,
                outputs,
                ScriptSymbols { values: &symbols, sections: &symbol_sections },
                objects.as_ref().unwrap_or(input.script_objsyms),
                &data,
                (input.page, if input.headerless { 0 } else { headers }, &replayed.empty),
            )?);
            if input.arch.big_endian() {
                for fill in &mut fills[start..] {
                    fill.pattern.reverse();
                }
            }
            let (relro_addr, relro_size) = effective_relro.unwrap_or((0, 0));
            let relro_offset = outputs
                .iter()
                .find(|s| {
                    s.flags & bald_elf_types::SHF_ALLOC != 0
                        && !s.is_nobits()
                        && s.addr <= relro_addr
                        && relro_addr < s.addr + s.size
                })
                .map_or(FileOffset::new(relro_addr.saturating_sub(base)), |s| s.offset + (relro_addr - s.addr));
            let mut off = laid.file_end;
            bald_layout_unloaded::lay_out(outputs, input.order, &mut off);
            bald_layout_bin_names::refresh_metadata_offsets(input.script_plans, outputs);
            let unused_phdrs =
                if reserve_headers { (headers - ehdr_size(input.arch)) / phdr_size(input.arch) - phnum } else { 0 };
            return Ok(AssignedAddresses {
                headers_addr: laid.segments.iter().find(|s| s.offset == 0 && s.filesz >= headers).map(|s| s.vaddr),
                adjusted_phnum: Some(phnum + unused_phdrs),
                unused_phdrs,
                segments: laid.segments,
                vaddr: laid.image_end,
                file_data_end: off,
                block_bases: replayed.bases,
                script: PreparedScript {
                    script_phdrs: declared,
                    type_choices: replayed.type_choices,
                    script_writes: fills,
                    script_regions: regions,
                    ..PreparedScript::default()
                },
                script_syms: symbols,
                script_sym_sections: symbol_sections,
                relro_addr,
                relro_offset: relro_offset.get(),
                relro_size,
            });
        }
        previous = Some(next_geometry);
        addresses = next_addresses;
        previous_headers = Some(headers);
        headers = next_headers;
    }
    Err(bald_error::invalid_invocation("INSERT addresses and program headers do not settle"))
}
fn cursor_owners(
    script: &bald_script_sections::Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
) -> Vec<bool> {
    let text_prefix = script.insert_groups().any(|(i, _)| !i.after && i.section.as_bytes() == b".text");
    let mut owned = vec![false; outputs.len()];
    let mut previous = None;
    for id in order {
        let output = &outputs[*id];
        if output.flags & bald_elf_types::SHF_ALLOC == 0 || output.size == 0 {
            continue;
        }
        if output.script_index().is_none() {
            let trailing = previous.is_some_and(|command| {
                script.insert_groups().any(|(_, range)| {
                    range.contains(&command)
                        && script.commands()[command + 1..range.end]
                            .iter()
                            .any(|c| matches!(c, bald_script_sections::Command::Assign(a) if a.is_dot()))
                })
            });
            owned[id.index()] = trailing || text_prefix && output.name.as_ref() == b".text";
        }
        previous = output.script_index();
    }
    owned
}
// Input alignment can make a body ALIGN independent of its final address.
pub(super) fn reflow_needed(
    script: &bald_script_sections::Sections,
    plans: &[bald_layout_script_types::ScriptSecPlan],
    outputs: &[bald_layout_merge_types::OutputSection],
) -> bool {
    bald_script_inserts::needs_address_reflow(script)
        || plans.iter().any(|plan| {
            (plan.subalign.is_none() && outputs[plan.out_sec].script_index()
                .and_then(|index| script.commands()[index].output())
                .is_some_and(|output| output.subalign.is_some()))
                || plan.items.iter().any(|item| matches!(item, bald_layout_script_types::ScriptItem::SetDot { .. }))
        })
        // Generated tables acquire their payload after binning recorded INSERT dots.
        || !script.lld && plans.iter().any(|plan| plan.items.iter().any(|item|
            matches!(item, bald_layout_script_types::ScriptItem::Synthetic { .. } | bald_layout_script_types::ScriptItem::DynamicRelocations { .. })))
        || bald_script_inserts::has_body_alignment(script) && plans.iter().any(|plan| {
            let output = &outputs[plan.out_sec];
            output.flags & bald_elf_types::SHF_ALLOC != 0 && plan.items.iter().any(|item| matches!(item,
                bald_layout_script_types::ScriptItem::Align(n) if !output.align.is_multiple_of((*n).max(1))))
        })
}
