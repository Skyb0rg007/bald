//! Emission is separate from the unclaimed link's contiguous writer.
use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_input_types::{FileRef, InputSectionId, SectionRelocationId};
use bald_layout_dynamic_inputs::Groups;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::AuthDataSites;
use bald_output_dyn_records::context::{RelocationInfo, RelocationLayout};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashSet;

fn subset(
    sites: &[Vec<SectionRelocationId>],
    selected: impl Fn(InputSectionId) -> bool,
) -> Vec<Vec<SectionRelocationId>> {
    sites
        .iter()
        .enumerate()
        .map(|(file, sites)| {
            sites
                .iter()
                .copied()
                .filter(|s| selected(InputSectionId::from_usize_unchecked(file, s.section().index())))
                .collect()
        })
        .collect()
}
fn auth_subset(sites: Option<&AuthDataSites>, selected: impl Fn(InputSectionId) -> bool) -> Option<AuthDataSites> {
    sites.map(|sites| {
        sites
            .iter()
            .map(|(file, sites)| {
                (*file, sites.iter().copied().filter(|s| selected(InputSectionId::new(*file, s.section()))).collect())
            })
            .collect()
    })
}

#[cold]
pub fn emit<'link>(
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: RelocationLayout<'_, 'link>,
    dynamic: RelocationInfo<'_>,
    groups: &Groups,
) -> Result<()> {
    let claimed: FxHashSet<_> = groups.groups.iter().flat_map(|g| g.source.inputs().iter().copied()).collect();
    let sites = subset(layout.abs64_sites, |source| !claimed.contains(&source));
    let auth = auth_subset(layout.auth_data_sites, |source| !claimed.contains(&source));
    if groups.groups.iter().any(|g| g.source.inputs().is_empty()) {
        super::got::emit(
            out,
            files,
            resolution,
            RelocationLayout { abs64_sites: &sites, auth_data_sites: auth.as_ref(), ..layout },
            dynamic,
            groups,
        )?;
    } else {
        bald_output_dyn_relocs::write_dynamic(
            out,
            files,
            resolution,
            RelocationLayout { abs64_sites: &sites, auth_data_sites: auth.as_ref(), ..layout },
            dynamic,
        )?;
    }
    let mut shadow = layout.outsecs.to_vec();
    shadow[groups.pool].offset = FileOffset::new(0);
    shadow[groups.pool].sh_type =
        if layout.arch.uses_rela() { bald_elf_types::SHT_RELA } else { bald_elf_types::SHT_REL };
    for group in &groups.groups {
        let sources = group.source.inputs();
        if sources.is_empty() {
            continue;
        }
        let Some(id) = group.section.filter(|&id| !layout.outsecs[id].is_nobits()) else {
            continue;
        };
        let (sites, auth) = if let [source] = sources {
            (
                subset(layout.abs64_sites, |input| input == *source),
                auth_subset(layout.auth_data_sites, |input| input == *source),
            )
        } else {
            let sources: FxHashSet<_> = sources.iter().copied().collect();
            (
                subset(layout.abs64_sites, |input| sources.contains(&input)),
                auth_subset(layout.auth_data_sites, |input| sources.contains(&input)),
            )
        };
        let bytes = group.count * layout.arch.reloc_entry_size();
        shadow[groups.pool].size = bytes;
        let mut scratch = vec![0; usize::try_from(bytes)?];
        bald_output_dyn_relocs::write_dynamic_inputs(
            &mut scratch,
            files,
            resolution,
            RelocationLayout {
                outsecs: &shadow,
                abs64_sites: &sites,
                auth_data_sites: auth.as_ref(),
                cet: None,
                ..layout
            },
            RelocationInfo { rela_dyn_sec: Some(groups.pool), relacount: group.relative, ..dynamic },
        )?;
        let at = usize::try_from(layout.outsecs[id].offset.get())?;
        out.get_mut(at..at + scratch.len())
            .ok_or_else(|| anyhow::anyhow!("claimed dynamic relocations exceed output"))?
            .copy_from_slice(&scratch);
    }
    Ok(())
}

/// GNU's tags span allocated generated relocation inputs, including those a
/// script put outside the default pool. Counts exclude discarded inputs.
pub fn range(groups: &Groups, outsecs: &[OutputSection], pooled: bool, stride: u64) -> (u64, u64) {
    let pool_count = groups.pool_count();
    let mut first = if pooled && pool_count != 0 { outsecs[groups.pool].addr } else { u64::MAX };
    let mut count = if pooled { pool_count } else { 0 };
    for group in &groups.groups {
        if let Some(id) = group.section.filter(|&id| !outsecs[id].is_nobits()) {
            first = first.min(outsecs[id].addr);
            count += group.count;
        }
    }
    (if count == 0 { 0 } else { first }, count * stride)
}

/// One contiguous output host sorts all of its GNU combreloc inputs together.
#[cold]
pub fn joined(groups: &Groups, outsecs: &[OutputSection], stride: u64) -> Option<(u64, u64, u64)> {
    if stride == 0 {
        return None;
    }
    let pool = &outsecs[groups.pool];
    let mut first = u64::MAX;
    let mut end = 0;
    let mut first_addr = u64::MAX;
    let mut end_addr = 0;
    let mut count = 0;
    let mut relative = 0;
    for (id, n, r) in std::iter::once((
        groups.pool,
        groups.pool_count(),
        groups.original_relative - groups.groups.iter().map(|g| g.relative).sum::<u64>(),
    ))
    .chain(groups.groups.iter().filter_map(|g| Some((g.section?, g.count, g.relative))))
    {
        let section = &outsecs[id];
        if n == 0 || section.is_nobits() {
            continue;
        }
        if section.name != pool.name {
            return None;
        }
        first = first.min(section.offset.get());
        end = end.max(section.offset.get().checked_add(n.checked_mul(stride)?)?);
        first_addr = first_addr.min(section.addr);
        end_addr = end_addr.max(section.addr.checked_add(n.checked_mul(stride)?)?);
        count += n;
        relative += r;
    }
    let size = count.checked_mul(stride)?;
    (count != 0 && end.checked_sub(first) == Some(size) && end_addr.checked_sub(first_addr) == Some(size))
        .then_some((first, size, relative))
}

/// RELCOUNT/RELACOUNT describes the leading records of the advertised range,
/// which can start in a claimed input before the default pool.
pub fn relative_prefix(groups: &Groups, outsecs: &[OutputSection], pooled: u64, combine: bool, stride: u64) -> u64 {
    if combine && let Some((_, _, count)) = joined(groups, outsecs, stride) {
        return count;
    }
    let own = groups
        .groups
        .iter()
        .filter(|g| g.section.is_some_and(|id| outsecs[id].name == outsecs[groups.pool].name))
        .map(|g| g.relative)
        .sum::<u64>();
    let first =
        groups.groups.iter().filter_map(|g| Some((outsecs[g.section?].addr, g.relative))).min_by_key(|(at, _)| *at);
    first
        .filter(|(at, _)| groups.pool_count() == 0 || *at < outsecs[groups.pool].addr)
        .map_or(pooled, |(_, relative)| (pooled + own).min(relative))
}
