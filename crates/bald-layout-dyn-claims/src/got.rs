//! GNU i386's linker-created `.rel.got` input, separate from object inputs.
use anyhow::{Result, bail};
use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHT_REL};
use bald_input_types::FileRef;
use bald_layout_dynamic_inputs::{Group, Groups};
use bald_layout_script_types::{OutSecs, ScriptItem, ScriptSecPlan};
use bald_output_dyn_records::context::{RelocationInfo, RelocationLayout};
use bald_resolve_types::Resolution;
use bald_script_sections::{InputSpecId, Place, Sections};
use rustc_hash::FxHashMap;

pub(super) fn configure(
    script: &Sections,
    owner: FileRef<'_>,
    outsecs: &mut OutSecs,
    plans: &[ScriptSecPlan],
    replacements: &mut FxHashMap<InputSpecId, Vec<ScriptItem>>,
    (count, relative): (u64, u64),
) -> Result<Option<Group>> {
    if count == 0 {
        return Ok(None);
    }
    let source = owner.origin.source(owner.name);
    let Some(selected) = script.place(source, b".rel.got", SHF_ALLOC) else {
        return Ok(None);
    };
    if Some(selected) == script.place(source, b".rel.dyn", SHF_ALLOC) {
        return Ok(None);
    }
    let section = match selected {
        Place::Discard => None,
        Place::Into { name, rank, .. } => {
            let plan = plans
                .iter()
                .find(|plan| {
                    plan.items.iter().any(|item| matches!(item, ScriptItem::RelocationSlot { spec } if *spec == rank))
                })
                .ok_or_else(|| anyhow::anyhow!("missing GNU GOT relocation input slot"))?;
            if plan.noload() {
                bail!("GNU GOT relocation output section has no contents (NOLOAD)");
            }
            let id = outsecs.add_unique(name, SHF_ALLOC, SHT_REL);
            outsecs.secs[id].size = count * 8;
            outsecs.secs[id].entsize = 8;
            outsecs.secs[id].set_generated_alignment(4);
            outsecs.secs[id].combine_with(plan.out_sec, false);
            outsecs.secs[plan.out_sec].align =
                outsecs.secs[plan.out_sec].align.max(bald_layout_script_types::header_align(4, plan.subalign, false));
            replacements.entry(rank).or_default().push(ScriptItem::DynamicRelocations {
                section: id,
                size: count * 8,
                align: 4,
            });
            Some(id)
        }
    };
    Ok(Some(Group { source: None, section, count, relative }))
}

pub(super) fn emit<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
    groups: &Groups,
    group: &Group,
) -> Result<()> {
    let count = groups.pool_count() + group.count;
    let relative =
        groups.original_relative - groups.groups.iter().filter(|g| g.source.is_some()).map(|g| g.relative).sum::<u64>();
    let mut shadow = layout.outsecs.to_vec();
    shadow[groups.pool].offset = FileOffset::new(0);
    shadow[groups.pool].size = count * 8;
    shadow[groups.pool].sh_type = SHT_REL;
    let mut scratch = vec![0; usize::try_from(count * 8)?];
    bald_output_dyn_relocs::write_dynamic(
        &mut scratch,
        files,
        resolution,
        RelocationLayout { outsecs: &shadow, ..layout },
        RelocationInfo { rela_dyn_sec: Some(groups.pool), relacount: relative, ..dynamic },
    )?;
    let mut pool = Vec::with_capacity(usize::try_from(groups.pool_count() * 8)?);
    let mut got = Vec::with_capacity(usize::try_from(group.count * 8)?);
    for record in scratch.as_chunks::<8>().0 {
        let address = u32::from_le_bytes(record[..4].try_into().unwrap()) as u64;
        let target = if address.wrapping_sub(layout.got_addr) < layout.got.size { &mut got } else { &mut pool };
        target.extend_from_slice(record);
    }
    let prefix =
        got.as_chunks::<8>().0.iter().take_while(|r| r[4] == bald_elf_types::R_386_RELATIVE as u8).count() as u64;
    if got.len() as u64 != group.count * 8 || pool.len() as u64 != groups.pool_count() * 8 || prefix != group.relative {
        bail!("GNU GOT relocation ownership count disagrees with emitted records");
    }
    for (id, bytes) in [(dynamic.rela_dyn_sec, pool), (group.section, got)] {
        if let Some(id) = id.filter(|&id| !layout.outsecs[id].is_nobits()) {
            let at = usize::try_from(layout.outsecs[id].offset.get())?;
            out.get_mut(at..at + bytes.len())
                .ok_or_else(|| anyhow::anyhow!("GNU GOT relocations exceed output"))?
                .copy_from_slice(&bytes);
        }
    }
    Ok(())
}
