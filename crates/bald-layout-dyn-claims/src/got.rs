//! GNU linker-created `.rel[a].got` inputs, separate from object inputs.
use anyhow::{Result, bail};
use bald_address_domains::FileOffset;
use bald_elf_types::{Arch, SHF_ALLOC, SHT_REL, SHT_RELA};
use bald_input_types::FileRef;
use bald_layout_dynamic_inputs::{Group, Groups, Source};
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
    (arch, source, count, relative): (Arch, Source, u64, u64),
) -> Result<Option<Group>> {
    if count == 0 {
        return Ok(None);
    }
    let stride = arch.reloc_entry_size();
    let align = arch.word_size();
    let section_type = if arch.uses_rela() { SHT_RELA } else { SHT_REL };
    let prefix = if arch.uses_rela() { b".rela".as_slice() } else { b".rel" };
    let suffix = match source {
        Source::Got => b".got".as_slice(),
        Source::Copy { readonly: false } => b".bss",
        Source::Copy { readonly: true } => b".data.rel.ro",
        Source::Input(_) | Source::Orphan(_) => bail!("object relocation used as a generated input"),
    };
    let name = [prefix, suffix].concat();
    let pool = if arch.uses_rela() { b".rela.dyn".as_slice() } else { b".rel.dyn" };
    let file = owner.origin.source(owner.name);
    let Some(selected) = script.place(file, &name, SHF_ALLOC) else {
        return Ok(None);
    };
    if selected != Place::Discard && Some(selected) == script.place(file, pool, SHF_ALLOC) {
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
            let id = outsecs.add_unique(name, SHF_ALLOC, section_type);
            outsecs.secs[id].size = count * stride;
            outsecs.secs[id].entsize = stride;
            outsecs.secs[id].set_generated_alignment(align);
            outsecs.secs[id].combine_with(plan.out_sec, false);
            outsecs.secs[plan.out_sec].align = outsecs.secs[plan.out_sec]
                .align
                .max(bald_layout_script_types::header_align(align, plan.subalign, false));
            replacements.entry(rank).or_default().push(ScriptItem::DynamicRelocations {
                section: id,
                size: count * stride,
                align,
            });
            Some(id)
        }
    };
    Ok(Some(Group { source, section, count, relative }))
}

pub(super) fn emit<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
    groups: &Groups,
) -> Result<()> {
    let stride = layout.arch.reloc_entry_size();
    let generated: Vec<_> = groups.groups.iter().filter(|g| g.source.inputs().is_empty()).collect();
    let count = groups.pool_count() + generated.iter().map(|g| g.count).sum::<u64>();
    let relative = groups.original_relative
        - groups.groups.iter().filter(|g| !g.source.inputs().is_empty()).map(|g| g.relative).sum::<u64>();
    let mut shadow = layout.outsecs.to_vec();
    shadow[groups.pool].offset = FileOffset::new(0);
    shadow[groups.pool].size = count * stride;
    shadow[groups.pool].sh_type = if layout.arch.uses_rela() { SHT_RELA } else { SHT_REL };
    let mut scratch = vec![0; usize::try_from(count * stride)?];
    bald_output_dyn_relocs::write_dynamic(
        &mut scratch,
        files,
        resolution,
        RelocationLayout { outsecs: &shadow, ..layout },
        RelocationInfo { rela_dyn_sec: Some(groups.pool), relacount: relative, ..dynamic },
    )?;
    let mut partitioned: Vec<Vec<u8>> =
        generated.iter().map(|g| Vec::with_capacity((g.count * stride) as usize)).collect();
    let mut pool = Vec::with_capacity(usize::try_from(groups.pool_count() * stride)?);
    for record in scratch.chunks_exact(stride as usize) {
        let (address, kind) = fields(record, layout.arch);
        let source = if address.wrapping_sub(layout.got_addr) < layout.got.size {
            Some(Source::Got)
        } else if kind == bald_elf_arch_dynamic::r_copy(layout.arch) {
            dynamic.copies.iter().find(|c| c.address == address).map(|c| Source::Copy { readonly: c.readonly })
        } else {
            None
        };
        let target = generated
            .iter()
            .position(|g| Some(&g.source) == source.as_ref())
            .map_or(&mut pool, |index| &mut partitioned[index]);
        target.extend_from_slice(record);
    }
    if pool.len() as u64 != groups.pool_count() * stride {
        bail!("GNU generated relocation ownership count disagrees with emitted pool");
    }
    let mut write = |section: Option<bald_layout_merge_types::OutputSectionId>, bytes: &[u8]| -> Result<()> {
        if let Some(id) = section.filter(|&id| !layout.outsecs[id].is_nobits()) {
            let at = usize::try_from(layout.outsecs[id].offset.get())?;
            out.get_mut(at..at + bytes.len())
                .ok_or_else(|| anyhow::anyhow!("GNU generated relocations exceed output"))?
                .copy_from_slice(bytes);
        }
        Ok(())
    };
    write(dynamic.rela_dyn_sec, &pool)?;
    for (group, bytes) in generated.into_iter().zip(partitioned) {
        let prefix = bytes
            .chunks_exact(stride as usize)
            .take_while(|r| fields(r, layout.arch).1 == bald_elf_arch_dynamic::r_relative(layout.arch))
            .count() as u64;
        if bytes.len() as u64 != group.count * stride || prefix != group.relative {
            bail!("GNU generated relocation ownership count disagrees with emitted records");
        }
        write(group.section, &bytes)?;
    }
    Ok(())
}

fn fields(record: &[u8], arch: Arch) -> (u64, u32) {
    // Records are in host order here; target byte swapping follows emission.
    if arch.is_32bit() {
        (u32::from_le_bytes(record[..4].try_into().unwrap()) as u64, u32::from(record[4]))
    } else {
        (u64::from_le_bytes(record[..8].try_into().unwrap()), u32::from_le_bytes(record[8..12].try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::fields;
    use bald_elf_types::Arch;
    #[test]
    fn generated_record_fields_follow_elf_class_before_target_byte_swapping() {
        for arch in [Arch::X86, Arch::ArmBe, Arch::Ppc32, Arch::X86_64, Arch::Aarch64Be, Arch::S390x] {
            let mut bytes = vec![0; arch.reloc_entry_size() as usize];
            let kind = bald_elf_arch_dynamic::r_copy(arch);
            if arch.is_32bit() {
                bytes[..4].copy_from_slice(&0xfedc_ba98_u32.to_le_bytes());
                bytes[4..8].copy_from_slice(&((123 << 8) | kind).to_le_bytes());
            } else {
                bytes[..8].copy_from_slice(&0xfedc_ba98_u64.to_le_bytes());
                bytes[8..16].copy_from_slice(&((123_u64 << 32) | u64::from(kind)).to_le_bytes());
            }
            assert_eq!(fields(&bytes, arch), (0xfedc_ba98, kind));
        }
    }
}
