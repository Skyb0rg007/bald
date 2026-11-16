//! LLD assigns each section once, using its last declared LOAD's first member.
use crate::SegmentPolicy;
use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_output::congruent;
use bald_layout_script_phdr_members::file_members_with_anchors;

pub(super) fn offsets(
    outputs: &mut [OutputSection],
    order: &[OutputSectionId],
    headers: u64,
    policy: &SegmentPolicy<'_>,
) -> Result<u64> {
    let membership = file_members_with_anchors(policy.script, outputs, order, policy.anchors)?;
    let tls_first = policy
        .script
        .phdrs()
        .iter()
        .position(|header| header.p_type == bald_elf_types::PT_TLS)
        .and_then(|index| membership.members[index].first().copied());
    let mut off = headers;
    for &id in order {
        let i = id.index();
        if outputs[i].flags & SHF_ALLOC == 0 {
            continue;
        }
        let owner = membership.owners[i];
        let first = owner.and_then(|g| membership.members[g].first().copied());
        let pos = if outputs[i].is_nobits() && first != Some(i) && tls_first != Some(i) {
            // Only the first section of a LOAD/TLS needs an aligned offset.
            // Later NOBITS sections consume no file padding, even when their
            // virtual addresses are aligned further forward.
            off
        } else if let Some(first) = first {
            if first == i {
                congruent(off, outputs[i].addr, policy.page.max(outputs[i].align))
            } else {
                outputs[first].offset.get().wrapping_add(outputs[i].addr.wrapping_sub(outputs[first].addr))
            }
        } else {
            congruent(off, 0, outputs[i].align.max(1))
        };
        outputs[i].offset = FileOffset::new(pos);
        if !outputs[i].is_nobits() {
            off = pos + outputs[i].size;
        }
    }
    Ok(off)
}

/// LLD creates headers before address assignment and before removing empty LOADs.
pub fn header_loads(
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    rules: bald_layout_placement::SegmentRules,
    script: &bald_script_sections::Sections,
) -> u64 {
    header_loads_retained(outputs, order, rules, script, &Default::default())
}

/// Reuse the script's retention analysis across address-settling passes.
pub fn header_loads_retained(
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    rules: bald_layout_placement::SegmentRules,
    script: &bald_script_sections::Sections,
    retention: &bald_script_empty_policy::Retention,
) -> u64 {
    header_loads_prepared(outputs, order, rules, script, retention, &[])
}

/// Before the first address walk, a backend host can still have size zero
/// even though the prepared replay already knows it will contain bytes. An
/// orphan keeps the previous memory region and no load region, as in LLD.
pub fn header_loads_prepared(
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    rules: bald_layout_placement::SegmentRules,
    script: &bald_script_sections::Sections,
    retention: &bald_script_empty_policy::Retention,
    initial_nonempty: &[bool],
) -> u64 {
    let Some(lld) = rules.lld else {
        return 0;
    };
    let mut count = 1;
    let mut flags = bald_elf_types::PF_R;
    let mut previous = None;
    let mut relro = crate::relro::Run::default();
    let got_host = lld.relro.and_then(|_| crate::relro::got_host(outputs, script));
    let script_relro = script.relro_commands();
    for &id in order {
        let sec = &outputs[id];
        if sec.flags & SHF_ALLOC == 0
            || sec.is_nobits() && sec.flags & bald_elf_types::SHF_TLS != 0
            || !initial_nonempty.get(id.index()).copied().unwrap_or(false) && absent(sec, script, retention)
        {
            continue;
        }
        let next = sec.perm_for(true);
        let description = sec.script_index().and_then(|i| match &script.commands()[i] {
            bald_script_sections::Command::Output(o) => Some(o),
            bald_script_sections::Command::Assign(_)
            | bald_script_sections::Command::Discard(_)
            | bald_script_sections::Command::Assert(..) => None,
        });
        let orphan: (Option<&[u8]>, _) = (previous.and_then(|(region, _)| region), None);
        let regions = description.map_or(orphan, |o| (o.region.as_deref(), o.lma_region.as_deref()));
        let changed = previous.is_some_and(|p| p != regions)
            || previous.is_some() && description.is_some_and(|o| o.at.is_some() || o.overlay.is_some());
        let relro_end = lld.relro.is_some_and(|now| {
            relro.step(
                sec,
                now,
                got_host == Some(id.index()) || sec.script_index().is_some_and(|i| script_relro.contains(&i)),
                None,
            )
        });
        if lld.breaks(flags, next) || changed || relro_end {
            count += 1;
            flags = next;
        }
        previous = Some(regions);
    }
    count
}

/// Selectors for absent backend inputs do not create an LLD output section.
/// Actual empty inputs and descriptions with symbols/address users still do;
/// selected PROVIDEs join the prepared retention bitmap.
pub fn absent(
    output: &OutputSection,
    script: &bald_script_sections::Sections,
    retention: &bald_script_empty_policy::Retention,
) -> bool {
    output.size == 0
        && !output.inputs.any()
        && !output.inputs.boundary()
        && output.script_index().is_some_and(|command| {
            script.commands()[command].output().is_some_and(|description| {
                description.body.iter().all(|item| {
                    matches!(item, bald_script_sections::SecCommand::Input(_))
                        || matches!(item, bald_script_sections::SecCommand::Assign(a) if a.provide)
                }) && !description.overlay_lead
                    && !retention.keeps(script, command)
            })
        })
}
