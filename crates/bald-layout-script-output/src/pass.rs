//! Per-pass facts the script walker derives without per-section state.
use bald_elf_types::SHF_ALLOC;
use bald_error::implementation::{literal, message, missing};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::RelroBounds;
use bald_script_symbol_types::snapshots::Overlay;
/// DATA_SEGMENT_ALIGN (start, end) and DATA_SEGMENT_RELRO_END (end, padded
/// end, prefix end) as the walker recorded them.
pub type RelroMarks = (Option<(u64, u64)>, Option<(u64, u64, u64)>);
/// The RELRO bounds a pass's DATA_SEGMENT_ALIGN/RELRO_END assignments describe.
pub fn relro_bounds(
    outsecs: &[OutputSection],
    (data_segment, relro_end): RelroMarks,
    (adjusted, lld): (bool, bool),
) -> anyhow::Result<Option<RelroBounds>> {
    Ok(match (data_segment, relro_end) {
        (Some((start, _)), Some((end, pad_end, prefix))) if start <= end || adjusted => {
            let inside = (outsecs.iter())
                .filter(|o| o.flags & SHF_ALLOC != 0 && (start..end).contains(&o.addr));
            let live = inside.clone().any(|o| o.size > 0 && o.addr < prefix);
            (live || adjusted || !lld).then(|| RelroBounds {
                start,
                content_end: end,
                prefix_end: prefix,
                region_end: pad_end,
                align: inside.fold(1, |align, o| align.max(o.align)),
            })
        }
        (_, Some(_)) if !lld => {
            return Err(literal(
                "linker script: invalid assignment to location counter",
            ));
        }
        _ => None,
    })
}

/// OVERLAY group effects for a member that has no output section.
///
/// LLD always keeps the lead's header and ends the group with
/// `. = base + max(size)` whatever members survive, so a dropped later
/// member there only leaves `.` at the group's end.
///
/// GNU keeps every member statement, emitted or not: the lead member's
/// address and load address fix the group base (`overlay_vma` is `ADDR` of
/// the lead), later members load after it, and the last member leaves `.` at
/// base plus the largest member. An empty member therefore still opens the
/// group and moves `.`, independently of how many members are emitted.
/// Returns the location counter after the member.
pub fn absent_overlay_member(
    overlay: &mut Overlay,
    last_load: &mut Option<(u64, u64)>,
    group: u32,
    (address, at): (u64, Option<u64>),
) -> u64 {
    if overlay.group != Some(group) {
        // Without AT, the lead keeps the previous section's VMA/LMA distance.
        let lma = at.unwrap_or_else(|| {
            last_load.map_or(address, |(vma, lma)| {
                address.wrapping_add(lma.wrapping_sub(vma))
            })
        });
        *overlay = Overlay {
            explicit_lma: at.is_some(),
            interrupted: false,
            group: Some(group),
            vma: address,
            lma,
            end: address,
        };
        *last_load = Some((address, lma));
    }
    overlay.end
}

/// An absent output diagnoses its header. An assignment-owned empty output
/// retains its AT query value; an OVERLAY also establishes following LMAs.
pub fn absent_header(
    output: &bald_script_sections::OutputSection,
    start: u64,
    dot: u64,
    lld: bool,
    at_required: bool,
    mut eval: impl FnMut(&bald_script_expr::Expr, u64, bool) -> anyhow::Result<u64>,
) -> anyhow::Result<(u64, u64, Option<u64>)> {
    let address = output
        .addr
        .as_ref()
        .map_or(Ok(start), |e| eval(e, dot, true))?;
    let alignment = output.align.as_ref().map_or(Ok(1), |e| eval(e, dot, false));
    let alignment = if lld {
        alignment?
    } else {
        alignment.unwrap_or(1)
    }
    .max(1);
    if lld && let Some(expression) = &output.subalign {
        eval(expression, dot, false)?;
    }
    let rounded = alignment.checked_next_power_of_two();
    if lld && !alignment.is_power_of_two() {
        return Err(literal("alignment must be power of 2"));
    }
    let address = match rounded {
        Some(alignment) => address
            .checked_next_multiple_of(alignment)
            .ok_or_else(|| literal("section alignment exceeds the address space"))?,
        None if !lld => address,
        None => return Err(literal("alignment must be power of 2")),
    };
    if lld && let Some(expression) = &output.at {
        let mut symbols = Vec::new();
        expression.value_refs(&mut symbols);
        for name in symbols {
            eval(&bald_script_expr::Expr::Sym(name.into()), address, false)?;
        }
    }
    let at = if output.overlay.is_some() || !lld && at_required {
        output
            .at
            .as_ref()
            .map(|e| eval(e, address, false))
            .transpose()?
    } else if !lld {
        output
            .at
            .as_ref()
            .and_then(|e| eval(e, address, false).ok())
    } else {
        None
    };
    Ok((address, alignment, at))
}

/// GNU retains zero-sized input descriptions in the per-region LMA history.
pub fn note_load(
    loads: &mut bald_script_symbol_types::snapshots::LoadTracking,
    (vma, effective, load): (Option<usize>, Option<usize>, Option<usize>),
    (address, lma): (u64, u64),
    advances: bool,
) {
    if load.is_none() && advances {
        loads.last[bald_layout_script_types::region_slot(vma)] = Some((address, lma));
    }
    loads.previous = Some((effective, load));
}

/// The LMA rule is independent of address-walk mutation and byte replay.
pub fn load_address(
    (section, output): (&OutputSection, Option<&bald_script_sections::OutputSection>),
    overlay: &Overlay,
    regions: &[bald_script_symbol_types::snapshots::Region],
    (vma_region, lma_region): (Option<usize>, Option<usize>),
    (at_value, last): (Option<u64>, Option<(u64, u64)>),
    (partial, lld): (bool, bool),
    (padding, declared_align): (u64, u64),
) -> u64 {
    use bald_arithmetic::align_up_pow2 as align_up;
    let (address, size) = (section.addr, section.size);
    let allocated = section.flags & SHF_ALLOC != 0;
    let in_overlay = output
        .and_then(|o| o.overlay)
        .is_some_and(|group| Some(group) == overlay.group);
    let at = output.and_then(|o| o.at.as_ref());
    let named_address = output.is_some_and(|output| output.addr.is_some());
    let (padding, align) = if named_address {
        (0, if lld { 1 } else { declared_align })
    } else {
        (padding, section.align.max(1))
    };
    if partial && (lld || at.is_none() && lma_region.is_none())
        || in_overlay
            && !lld
            && (overlay.interrupted
                || !overlay.explicit_lma
                    && vma_region.is_some()
                    && at.is_none()
                    && output.is_none_or(|o| o.lma_region.is_none()))
    {
        address
    } else if in_overlay {
        overlay.continuation_lma(address, partial && !lld)
    } else if let Some(value) = at_value {
        value
    } else if lld
        && overlay.group.is_some()
        && !overlay.interrupted
        && overlay.explicit_lma
        && allocated
        && output.is_none_or(|o| o.lma_region.is_none())
    {
        align_up(overlay.lma, align)
    } else if let Some(index) = lma_region {
        let cursor = regions[index].cursor;
        if lld && Some(index) == vma_region {
            // LLD expands the run-time region to dot before reading its LMA.
            align_up(cursor.max(address), section.align.max(1))
        } else if lld {
            last.map_or_else(
                || align_up(cursor + padding, section.align.max(1)),
                |(vma, lma)| address.wrapping_add(lma.wrapping_sub(vma)),
            )
        } else if output.is_some_and(|output| output.align_with_input)
            || Some(index) == vma_region && !named_address
        {
            cursor + padding
        } else {
            align_up(
                cursor,
                if lld {
                    section.align.max(1)
                } else {
                    declared_align
                },
            )
        }
    } else if let Some((last_vma, last_lma)) = last.filter(|_| allocated) {
        if !lld && address < last_vma && size != 0 && address + size <= last_vma {
            address
        } else {
            let inherited = address.wrapping_add(last_lma.wrapping_sub(last_vma));
            // Default-owned NOBITS tails following INSERT keep the inherited
            // delta. Realigning their LMA can split the tail into a LOAD that
            // erases the preceding initialized page when the kernel maps it.
            if lld || output.is_none() && section.sh_type == bald_elf_types::SHT_NOBITS {
                inherited
            } else {
                align_up(inherited, align)
            }
        }
    } else {
        address
    }
}

/// GNU propagates AT> only through an explicitly declared VMA region.
pub fn load_region(
    output: Option<&bald_script_sections::OutputSection>,
    script: &bald_script_sections::Sections,
    regions: &[bald_script_symbol_types::snapshots::Region],
    previous: Option<(Option<usize>, Option<usize>)>,
    (declared, vma): (Option<usize>, Option<usize>),
    (allocated, in_overlay): (bool, bool),
) -> anyhow::Result<(Option<usize>, Option<usize>)> {
    let effective = vma;
    let load = if !allocated && !script.lld && output.is_none_or(|o| o.lma_region.is_none()) {
        None
    } else {
        match output.and_then(|o| o.lma_region.as_deref()) {
            Some(name) => Some(bald_layout_script_state::region_index(
                script, regions, name,
            )?),
            None if !in_overlay && output.is_none_or(|o| o.addr.is_none() && o.at.is_none()) => {
                previous
                    .filter(|&(region, _)| !script.lld && declared.is_some() && region == declared)
                    .and_then(|(_, load)| load)
            }
            None => None,
        }
    };
    Ok((effective, load))
}

/// GNU checks memberships only for descriptions that survive; LLD ignores
/// every membership if the script declares no PHDRS command.
pub fn validate_phdr_names(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[OutputSection],
) -> anyhow::Result<()> {
    let script = inputs.layout.sections;
    if inputs.lld || !script.phdrs().is_empty() {
        return Ok(());
    }
    for (index, section) in outputs.iter().enumerate() {
        if inputs.stripped_output(index, section) {
            continue;
        }
        if let Some(description) = bald_layout_script_types::output_description(script, section)
            && let Some(name) = description.phdrs.iter().find(|name| *name != "NONE")
        {
            return Err(message(format!(
                "section {} assigned to non-existent phdr {name}",
                description.name
            )));
        }
    }
    Ok(())
}

/// End of TLS storage, whose NOBITS contribution does not advance image dot.
pub fn tls_bss_end(section: &OutputSection) -> anyhow::Result<u64> {
    section
        .addr
        .checked_add(section.size)
        .ok_or_else(|| missing("TLS bss extent overflows"))
}

/// INSERT convergence and emission share one effective RELRO region.
pub fn insert_relro_region(
    segments: &[bald_layout_placement::Segment],
    explicit: Option<RelroBounds>,
    (start, end): (Option<u64>, u64),
    page: u64,
    (enabled, lld): (bool, bool),
) -> Option<(u64, u64)> {
    if !enabled {
        return None;
    }
    let (start, end) = explicit
        .map(|bounds| (bounds.start, bounds.region_end))
        .or_else(|| start.map(|start| (start, bald_arithmetic::align_up_pow2(end, page))))?;
    let load = segments.iter().find(|segment| {
        segment.vaddr <= start && start < segment.vaddr.saturating_add(segment.memsz)
    })?;
    (end > start && (lld || load.flags & bald_elf_types::PF_X == 0)).then_some((start, end - start))
}

/// Stripped backend orphans still establish GNU's previous LMA position.
/// Raw-output cursor handling remains separate from ELF load history.
pub fn finish_empty_load(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    section: &OutputSection,
    description: Option<&bald_script_sections::OutputSection>,
    (loads, dot): (
        &mut bald_script_symbol_types::snapshots::LoadTracking,
        &mut u64,
    ),
    regions: (Option<usize>, Option<usize>, Option<usize>),
) -> bool {
    let backend = inputs.empty_backend_orphan(section);
    if inputs.layout.headerless
        && !inputs.lld
        && (backend || description.is_some_and(|output| output.noload))
    {
        *dot = section.addr;
        return true;
    }
    if backend
        && loads.last[bald_layout_script_types::region_slot(regions.0)]
            .is_none_or(|(previous, _)| section.addr >= previous)
    {
        note_load(
            loads,
            regions,
            (section.addr, section.lma.get()),
            !crate::is_tbss(section),
        );
    }
    backend
}

/// Ordinary and generated input descriptions retain GNU load history, even
/// when empty: a named empty relocation table can reset a following LMA.
pub fn note_input_load(
    (script, plan): (
        &bald_script_sections::Sections,
        Option<&bald_layout_script_types::ScriptSecPlan>,
    ),
    loads: &mut bald_script_symbol_types::snapshots::LoadTracking,
    section: &OutputSection,
    regions: (Option<usize>, Option<usize>, Option<usize>),
    addresses: (u64, u64),
) {
    if !script.lld
        && section.flags & SHF_ALLOC != 0
        && plan.is_some_and(|plan| {
            plan.items.iter().any(|item| {
                matches!(
                    item,
                    bald_layout_script_types::ScriptItem::Input { .. }
                        | bald_layout_script_types::ScriptItem::Synthetic { .. }
                )
            })
        })
    {
        note_load(loads, regions, addresses, !crate::is_tbss(section));
    }
}

/// GNU reports a backwards inherited placement even when it can reset its LMA.
pub fn warn_inherited_backwards(
    script: &bald_script_sections::Sections,
    (section, output): (&OutputSection, Option<&bald_script_sections::OutputSection>),
    overlay: &Overlay,
    (at, region, last): (Option<u64>, Option<usize>, Option<(u64, u64)>),
) {
    if !script.lld
        && section.flags & SHF_ALLOC != 0
        && at.is_none()
        && region.is_none()
        && !output
            .and_then(|output| output.overlay)
            .is_some_and(|group| overlay.group == Some(group))
        && last.is_some_and(|(previous, physical)| {
            previous != physical
                && section.addr < previous
                && section.size != 0
                && section.addr + section.size <= previous
        })
    {
        script
            .lazy_warnings
            .push_once_parts("dot moved backwards before `", &section.name, "'");
    }
}

/// LLD walks raw script addresses before serializing ET_REL addresses as zero.
/// MEMORY and AT placement are ignored, but output sizes still advance dot.
pub fn partial_lma(
    output: &mut OutputSection,
    (command, inputs): (Option<usize>, &bald_layout_script_state::PassInputs<'_>),
    (overlay, dot): (&mut Overlay, &mut u64),
) {
    output.lma = bald_address_domains::Lma::new(output.addr);
    let group = command
        .and_then(|index| inputs.layout.sections.commands().get(index))
        .and_then(bald_script_sections::Command::output)
        .and_then(|output| output.overlay);
    crate::advance_cursor(
        overlay,
        dot,
        group,
        (output.addr, output.addr, output.size),
        !crate::is_tbss(output),
    );
}
