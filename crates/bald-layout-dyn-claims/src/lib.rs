//! Cold per-input dynamic-relocation ownership for GNU scripts.
mod got;
pub mod write;
use anyhow::{Result, bail};
use bald_elf_types::{Arch, SHF_ALLOC, SHT_REL, SHT_RELA};
use bald_input_types::{FileRef, InputSectionId, SectionRelocationId};
use bald_layout_dynamic_inputs::{Group, Groups, Source};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::{OutSecs, ScriptItem, ScriptSecPlan};
use bald_layout_types::{AuthDataSites, DynInfo, IpltTable};
use bald_resolve_types::Resolution;
use bald_script_sections::{InputSpecId, Place, Sections};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;

pub struct Context<'a, 'link> {
    pub arch: Arch,
    pub lld: bool,
    pub pic: bool,
    pub relr_word: Option<u64>,
    pub placements: &'a [&'link mut [Placement]],
    pub sites: &'a [Vec<SectionRelocationId>],
    pub auth: Option<&'a AuthDataSites>,
    pub global_flags: &'a [u8],
    pub iplt: &'a IpltTable,
    pub deletions: &'a Deletions,
    pub got_counts: (u64, u64),
    pub addresses: Option<&'a [u64]>,
}

#[cold]
pub fn configure<'link>(
    script: Option<&Sections>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    outsecs: &mut OutSecs,
    plans: &mut [ScriptSecPlan],
    info: &mut DynInfo,
    cx: Context<'_, '_>,
) -> Result<()> {
    let Some(script) = script.filter(|_| !cx.lld) else {
        return Ok(());
    };
    if !plans.iter().any(|plan| {
        plan.items.iter().any(|item| matches!(item, ScriptItem::RelocationSlot { .. } | ScriptItem::ClassSlot { .. }))
    }) && !bald_script_relocation_inputs::discarded_inputs(script)
    {
        return Ok(());
    }
    let Some(pool) = info.layout.rela_dyn_sec else {
        return Ok(());
    };
    let empty = bald_aarch64_memtag::relocations::Tags::default();
    let tags =
        info.layout.memtag_globals.as_ref().filter(|_| cx.relr_word.is_some()).map_or(&empty, |state| &state.tags);
    let count_relocations = if tags.is_empty() {
        bald_layout_dyn_inputs::relocations::count_abs64_dynamic_relocations::<true, false>
    } else {
        bald_layout_dyn_inputs::relocations::count_abs64_dynamic_relocations::<true, true>
    };
    let mut sources = BTreeSet::new();
    for (file, sites) in cx.sites.iter().enumerate() {
        sources.extend(sites.iter().map(|s| InputSectionId::from_usize_unchecked(file, s.section().index())));
    }
    if let Some(auth) = cx.auth {
        for (file, sites) in auth {
            sources.extend(sites.iter().map(|s| InputSectionId::new(*file, s.section())));
        }
    }
    let stride = cx.arch.reloc_entry_size();
    let mut groups = Groups {
        pool,
        original_count: if info.layout.android_reloc_count != 0 {
            info.layout.android_reloc_count
        } else {
            outsecs.secs[pool].size / stride
        },
        original_relative: info.layout.relacount,
        groups: Vec::new(),
    };
    let mut replacements: FxHashMap<InputSpecId, Vec<ScriptItem>> = FxHashMap::default();
    let mut removed_relative = 0;
    let mut removed = 0;
    for source in sources {
        let object = files[source.file().index()];
        let selected =
            bald_script_relocation_inputs::placement(script, cx.arch, object, source.section().index(), files[0]);
        let orphan_name = if selected.is_none() && info.metadata.no_combreloc {
            let name = bald_script_relocation_inputs::name(cx.arch, object, source.section().index());
            script.place(files[0].origin.source(files[0].name), &name, SHF_ALLOC).is_none().then_some(name)
        } else {
            None
        };
        if selected.is_none() && orphan_name.is_none() {
            continue;
        }
        let mut subset = vec![Vec::new(); files.len()];
        subset[source.file().index()]
            .extend(cx.sites[source.file().index()].iter().copied().filter(|s| s.section() == source.section()));
        let counts = count_relocations(
            files,
            resolution,
            true,
            &info.metadata.preemptible,
            (cx.global_flags, cx.iplt),
            &subset,
            cx.pic,
            cx.relr_word,
            (&outsecs.secs, cx.placements),
            (cx.arch, false),
            cx.deletions,
            tags,
            cx.addresses,
        )?;
        let relative = if cx.relr_word.is_some() { counts.relative_unpackable } else { counts.relative };
        let mut count = relative + counts.symbolic;
        if let Some(auth) = cx.auth {
            let sites: AuthDataSites = auth
                .iter()
                .filter(|(file, _)| *file == source.file())
                .map(|(file, sites)| {
                    (*file, sites.iter().copied().filter(|s| s.section() == source.section()).collect())
                })
                .collect();
            if !sites.iter().all(|(_, sites)| sites.is_empty()) {
                if info.layout.auth_relr.as_ref().is_some_and(|s| s.section.is_some() && !s.fallback) {
                    bail!("GNU per-input dynamic-relocation claims cannot mix with authenticated RELR packing");
                }
                count += bald_pauth_data::count(
                    bald_pauth_data::Binding {
                        files,
                        resolution,
                        global_flags: cx.global_flags,
                        preemptible: &info.metadata.preemptible,
                    },
                    &sites,
                    &outsecs.secs,
                    cx.placements,
                )?
                .total;
            }
        }
        if count == 0 {
            continue;
        }
        if info.layout.android_reloc_count != 0 {
            bail!("GNU per-input dynamic-relocation claims cannot mix with Android packed relocations");
        }
        let payload = match selected {
            Some(Place::Into { name, rank, .. }) => {
                let plan = plans
                    .iter()
                    .find(|p| p.items.iter().any(|i| matches!(i, ScriptItem::RelocationSlot { spec } if *spec == rank)))
                    .ok_or_else(|| anyhow::anyhow!("missing GNU dynamic-relocation input slot"))?;
                let parent = plan.out_sec;
                let kind = if cx.arch.uses_rela() { SHT_RELA } else { SHT_REL };
                let id = outsecs.add_unique(name, SHF_ALLOC, kind);
                outsecs.secs[id].size = count * stride;
                outsecs.secs[id].entsize = stride;
                outsecs.secs[id].set_generated_alignment(cx.arch.word_size());
                outsecs.secs[id].combine_with(parent, false);
                if plan.noload() {
                    bail!("GNU dynamic-relocation output section has no contents (NOLOAD)");
                }
                outsecs.secs[parent].align = outsecs.secs[parent].align.max(bald_layout_script_types::header_align(
                    cx.arch.word_size(),
                    plan.subalign,
                    false,
                ));
                replacements.entry(rank).or_default().push(ScriptItem::DynamicRelocations {
                    section: id,
                    size: count * stride,
                    align: cx.arch.word_size(),
                });
                Some(id)
            }
            Some(Place::Discard) => None,
            None => {
                let name = orphan_name.unwrap();
                if let Some(group) = groups.groups.iter_mut().find(|group| {
                    matches!(group.source, Source::Orphan(_))
                        && group.section.is_some_and(|id| outsecs.secs[id].name.as_ref() == name.as_slice())
                }) {
                    let Source::Orphan(sources) = &mut group.source else { unreachable!() };
                    sources.push(source);
                    group.count += count;
                    group.relative += relative;
                    outsecs.secs[group.section.unwrap()].size += count * stride;
                    removed += count;
                    removed_relative += relative;
                    continue;
                }
                let id = outsecs.add_unique(&name, SHF_ALLOC, if cx.arch.uses_rela() { SHT_RELA } else { SHT_REL });
                outsecs.secs[id].size = count * stride;
                outsecs.secs[id].entsize = stride;
                outsecs.secs[id].set_generated_alignment(cx.arch.word_size());
                groups.groups.push(Group { source: Source::Orphan(vec![source]), section: Some(id), count, relative });
                removed += count;
                removed_relative += relative;
                continue;
            }
        };
        groups.groups.push(Group { source: Source::Input(source), section: payload, count, relative });
        removed += count;
        removed_relative += relative;
    }
    let copies = |readonly| {
        info.metadata.copies.iter().filter(|c| !c.duplicate && c.readonly == readonly).count() as u64
            + info
                .metadata
                .copy_aliases
                .iter()
                .filter(|a| a.copy_record && info.metadata.copies[a.copy.index()].readonly == readonly)
                .count() as u64
    };
    for (source, count, relative) in [
        (Source::Got, cx.got_counts.0, cx.got_counts.1),
        (Source::Copy { readonly: false }, copies(false), 0),
        (Source::Copy { readonly: true }, copies(true), 0),
    ] {
        if let Some(group) =
            got::configure(script, files[0], outsecs, plans, &mut replacements, (cx.arch, source, count, relative))?
        {
            removed += group.count;
            removed_relative += group.relative;
            groups.groups.push(group);
        }
    }
    if groups.groups.is_empty() {
        return Ok(());
    }
    let pool = separate_pool(outsecs, info, &mut groups, &mut replacements);
    outsecs.secs[pool].size = groups
        .original_count
        .checked_sub(removed)
        .ok_or_else(|| anyhow::anyhow!("per-input dynamic relocation counts exceed the pool"))?
        * stride;
    outsecs.secs[pool].set_generated_alignment(cx.arch.word_size());
    info.layout.relacount = groups
        .original_relative
        .checked_sub(removed_relative)
        .ok_or_else(|| anyhow::anyhow!("per-input relative relocation counts exceed the prefix"))?;
    for plan in plans {
        let old = std::mem::take(&mut plan.items);
        let mut positions = Vec::with_capacity(old.len() + 1);
        for item in old {
            positions.push(plan.items.len());
            if let ScriptItem::RelocationSlot { spec } = item {
                plan.items.extend(replacements.remove(&spec).unwrap_or_default());
            } else {
                plan.items.push(item);
            }
        }
        positions.push(plan.items.len());
        if plan.items.iter().any(|item| matches!(item, ScriptItem::DynamicRelocations { .. })) {
            plan.address_sensitive = true;
        }
        for group in &mut plan.order_groups {
            let range = group.range_mut();
            *range = positions[range.start]..positions[range.end];
        }
    }
    info.layout.input_relocations = Some(Box::new(groups));
    Ok(())
}

/// Refresh provisional INSERT sizes after the parallel input scans have joined.
#[cold]
pub fn refresh(plans: &[ScriptSecPlan], outsecs: &mut OutSecs, placements: &mut [&mut [Placement]]) -> Result<()> {
    let made = bald_layout_bin_script::linker_made(&outsecs.secs);
    for plan in
        plans.iter().filter(|plan| plan.items.iter().any(|item| matches!(item, ScriptItem::DynamicRelocations { .. })))
    {
        outsecs.secs[plan.out_sec].size =
            bald_layout_script_replay::replay_script_section(plan, 0, &made, placements, None)?.size;
    }
    Ok(())
}

/// A scripted pool can host selected records before its own generated bytes.
/// Give the backend its existing absorbed-payload identity in that case.
fn separate_pool(
    outsecs: &mut OutSecs,
    info: &mut DynInfo,
    groups: &mut Groups,
    replacements: &mut FxHashMap<InputSpecId, Vec<ScriptItem>>,
) -> bald_layout_merge_types::OutputSectionId {
    let host = groups.pool;
    if outsecs.secs[host].script_index().is_none() {
        return host;
    }
    let Some(first) =
        groups.groups.iter().filter_map(|g| g.section).find(|&id| outsecs.secs[id].name == outsecs.secs[host].name)
    else {
        return host;
    };
    let mut payload = outsecs.secs[host].clone();
    let id = outsecs.add_unique(&payload.name, payload.flags, payload.sh_type);
    payload.script_command = None;
    payload.script_name_primary = false;
    payload.inputs = Default::default();
    outsecs.secs[id] = payload;
    // The canonical backend must remain the first generated section of its
    // name for linker_made; selected records keep explicit replay identities.
    outsecs.secs.swap(first.index(), id.index());
    for group in &mut groups.groups {
        if group.section == Some(first) {
            group.section = Some(id);
        }
    }
    for item in replacements.values_mut().flatten() {
        if let ScriptItem::DynamicRelocations { section, .. } = item
            && *section == first
        {
            *section = id;
        }
    }
    outsecs.secs[host].backend_metadata = Default::default();
    outsecs.secs[host].size = 0;
    groups.pool = first;
    info.layout.rela_dyn_sec = Some(first);
    first
}

/// GNU combreloc gives unclaimed loader and PLT relocations one ELF header,
/// while keeping their payload spans distinct for writers and dynamic tags.
pub fn combine_orphan_relocations(
    script: &bald_script_sections::Sections,
    outsecs: &mut OutSecs,
    info: &DynInfo,
    plans: &mut [ScriptSecPlan],
) {
    if info.metadata.no_combreloc
        || script.insert().is_some()
        || script.default_precedes
        || script.place(script.linker_file(), b".rela.dyn", SHF_ALLOC).is_some()
        || script.place(script.linker_file(), b".rel.dyn", SHF_ALLOC).is_some()
    {
        return;
    }
    let Some(plt) = info.layout.rela_plt_sec else {
        return;
    };
    let dynamic = info.layout.rela_dyn_sec;
    if let Some(dynamic) = dynamic {
        for plan in plans.iter_mut() {
            let position = |id: bald_layout_merge_types::OutputSectionId| {
                plan.items.iter().position(|item| {
                    matches!(item, ScriptItem::Synthetic { name } if *name == outsecs.secs[id].name.as_ref())
                        || matches!(item, ScriptItem::DynamicRelocations { section, .. } if *section == id)
                })
            };
            if let (Some(pool), Some(plt_at)) = (position(dynamic), position(plt))
                && pool > plt_at
            {
                // Unmatched non-PLT records still belong to DT_RELA's
                // contiguous prefix when a script folds in the PLT table.
                let pool = plan.items.remove(pool);
                plan.items.insert(plt_at, pool);
            }
        }
    }
    // A script host can own the payload while retaining the default name.
    // Such a payload is not an orphan, even if the name-based claim lookup
    // intentionally leaves the default description available as an anchor.
    if plans.iter().any(|plan| {
        plan.items.iter().any(|item| match item {
            ScriptItem::Synthetic { name } => *name == outsecs.secs[plt].name.as_ref(),
            ScriptItem::DynamicRelocations { section, .. } => *section == plt,
            ScriptItem::ClassSlot { .. }
            | ScriptItem::Input { .. }
            | ScriptItem::Align(_)
            | ScriptItem::SetDot { .. }
            | ScriptItem::Advance(_)
            | ScriptItem::Data { .. }
            | ScriptItem::Symbol { .. }
            | ScriptItem::Fill { .. }
            | ScriptItem::Commons { .. }
            | ScriptItem::RelocationSlot { .. }
            | ScriptItem::Merged { .. } => false,
        })
    }) {
        return;
    }
    if script.claim_linker_made(&outsecs.secs[plt].name).is_some()
        || outsecs.secs[plt].script_index().is_some()
        || dynamic.is_some_and(|id| {
            script.claim_linker_made(&outsecs.secs[id].name).is_some() || outsecs.secs[id].script_index().is_some()
        })
    {
        return;
    }
    let kind = outsecs.secs[plt].sh_type;
    if !matches!(kind, SHT_REL | SHT_RELA) {
        return;
    }
    let name: &[u8] = if kind == SHT_RELA { b".rela.dyn" } else { b".rel.dyn" };
    if let Some(plan) =
        plans.iter_mut().find(|p| !script.default_precedes && outsecs.secs[p.out_sec].name.as_ref() == name)
    {
        // Per-input relocation claims can create this host before the pool
        // exists. Append the remaining backend tables after those claims.
        for id in dynamic.into_iter().chain(Some(plt)) {
            let section = &outsecs.secs[id];
            if plan.items.iter().any(|item| match item {
                ScriptItem::Synthetic { name } => *name == section.name.as_ref(),
                ScriptItem::DynamicRelocations { section, .. } => *section == id,
                ScriptItem::ClassSlot { .. }
                | ScriptItem::Input { .. }
                | ScriptItem::Align(_)
                | ScriptItem::SetDot { .. }
                | ScriptItem::Advance(_)
                | ScriptItem::Data { .. }
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. }
                | ScriptItem::Commons { .. }
                | ScriptItem::RelocationSlot { .. }
                | ScriptItem::Merged { .. } => false,
            }) {
                continue;
            }
            plan.items.push(ScriptItem::DynamicRelocations {
                section: id,
                size: section.size,
                align: section.backend_alignment(),
            });
            outsecs.secs[plan.out_sec].size += outsecs.secs[id].size;
        }
        plan.address_sensitive = true;
        outsecs.secs[plt].combine_with(plan.out_sec, true);
        return;
    }
    let first = dynamic.map_or(0, |id| outsecs.secs[id].size);
    let size = first + outsecs.secs[plt].size;
    let align = dynamic.map_or(outsecs.secs[plt].align, |id| outsecs.secs[id].align.max(outsecs.secs[plt].align));
    let host = outsecs.add_unique(name, SHF_ALLOC, kind);
    outsecs.by_name.insert(name.into(), host);
    outsecs.secs[host].size = size;
    outsecs.secs[host].set_generated_alignment(align);
    if let Some(dynamic) = dynamic {
        outsecs.secs[dynamic].combine_with(host, false);
    }
    outsecs.secs[plt].combine_with(host, true);
}
