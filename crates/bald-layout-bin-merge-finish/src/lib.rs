//! Final SHF_MERGE rebasing and write planning.
use anyhow::Result;
use rayon::prelude::*;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_merge_core::MergeInputId;
use bald_layout_bin_merge_dedup::{PreDedupN, expand_ordered, expand_results, first_result};
use bald_layout_bin_merge_names::MergeNameId;
use bald_layout_merge_types::{
    FragMap, LazyFrags, MergeFrag, MergeMapId, MergeWritePlan, MergeWritePlanBuilder, OutputSectionId,
};
use bald_layout_placement::Placement;
use bald_layout_script_types::OutSecs;

#[derive(Clone, Copy)]
pub struct MergeDedupContext<'a, 'opts, 'link> {
    pub naming: bald_layout_bin_names::OrphanNaming,
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub gc_sections: bool,
    pub script: Option<&'opts bald_script_sections::Sections>,
    pub merge_inputs: &'a [InputSectionId],
}

/// `gc_done` carries `gc_prescanned`'s result when it already ran.
#[derive(Clone, Copy)]
enum FinishedTable<'link> {
    Eager(&'link [MergeFrag]),
    Lazy(&'link LazyFrags<'link>),
}

pub fn finish_merge_dedup<'link, const SHARDS: usize, const OFFSETS: usize>(
    pd: PreDedupN<'link, OFFSETS>,
    context: MergeDedupContext<'_, '_, 'link>,
    outsecs: &mut OutSecs,
    placements: &mut [&'link mut [Placement]],
    merge: &mut Vec<FragMap<'link>>,
) -> Result<(bool, MergeWritePlan<'link>)> {
    let MergeDedupContext { storage, naming, files, gc_sections, script, merge_inputs } = context;
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    // Prove the u32 fragment-offset bound before GC compacts the shards.
    // no branch is added to either per-fragment dedup loop.
    if gc_sections {
        for shard in &pd.shards {
            for (ni, &size) in shard.sizes.iter().enumerate() {
                if size > u32::MAX as u64 {
                    return Err(bald_error::unsupported(format!(
                        "merged section {} is larger than 4 GiB",
                        String::from_utf8_lossy(pd.names[ni])
                    )));
                }
            }
        }
    }
    let PreDedupN {
        scanned,
        orders,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        mut frag_tables,
        frag_table_of,
        frag_table_sections,
        results,
        result_start,
        deferred,
        shards,
        many_merge_frags,
        compact_merge_radix,
    } = pd;

    // Intern the canonical output names in first-occurrence (command-line)
    // order.
    let mut osec_of: Vec<OutputSectionId> = Vec::with_capacity(names.len());
    for (ni, &nm) in names.iter().enumerate() {
        let meta = name_meta[ni];
        let (fl, ty) = (meta.flags, meta.kind);
        let idx = if meta.mbind == 0 {
            if script.is_some_and(|s| (s.default_precedes || s.insert().is_some()) && !s.lld) {
                outsecs.get_default_sec(nm, fl, ty)
            } else {
                outsecs.get_sec(nm, fl, ty)
            }
        } else {
            bald_layout_mbind::merge_section(outsecs, nm, fl, ty, meta.mbind)
        };
        outsecs.secs[idx].flags |= fl & (SHF_ALLOC | SHF_EXECINSTR);
        outsecs.secs[idx].align = outsecs.secs[idx].align.max(name_align[ni]);
        osec_of.push(idx);
    }
    let mut entry_sizes = vec![None; names.len()];
    let sec_out: Vec<OutputSectionId> = sec_ni
        .iter()
        .zip(merge_inputs)
        .map(|(&name, input)| {
            let id = osec_of[name.index()];
            {
                let sh = &files[input.file().index()].sections[input.section().index()];
                let metadata = (sh.sh_entsize, sh.sh_flags & (bald_elf_types::SHF_MERGE | bald_elf_types::SHF_STRINGS));
                let size = &mut entry_sizes[name.index()];
                *size = Some(match *size {
                    None => metadata,
                    Some(old) if old == metadata => old,
                    _ => (0, 0),
                });
            }
            id
        })
        .collect();
    for (id, size) in osec_of.iter().zip(entry_sizes) {
        if let Some((size, flags)) = size {
            let section = &mut outsecs.secs[*id];
            section.entsize = if section.size == 0 { size } else { 0 };
            section.flags &= !(bald_elf_types::SHF_MERGE | bald_elf_types::SHF_STRINGS);
            if section.entsize != 0 {
                section.flags |= flags;
            }
        }
    }
    let small_tail = (!naming.lld
        && !naming.replacing_script
        && files.first().is_some_and(|file| file.e_machine == bald_elf_types::EM_RISCV))
    .then(|| osec_of.iter().copied().find(|&id| outsecs.secs[id].name.as_ref() == b".sdata"))
    .flatten()
    .filter(|&id| outsecs.secs[id].size > 0)
    .map(|id| {
        let section = &mut outsecs.secs[id];
        let tail = (id, section.size, section.align);
        section.size = 0;
        tail
    });
    let noutsec = outsecs.secs.len();

    // Lay the shard regions end to end within each output section. The
    // fixed-size per-section array avoids a per-section allocation.
    let mut name_of_output: Vec<Option<MergeNameId>> = vec![None; noutsec];
    for (ni, &os) in osec_of.iter().enumerate() {
        name_of_output[os.index()] = Some(MergeNameId::from_usize_unchecked(ni));
    }
    let mut shard_base = vec![[0u64; SHARDS]; noutsec];
    for osec_i in 0..noutsec {
        let Some(name) = name_of_output[osec_i] else {
            continue;
        };
        for (sh, shard) in shards.iter().enumerate() {
            if shard.sizes[name.index()] > 0 {
                let osec = &mut outsecs.secs[osec_i];
                let base = align_up(osec.size, shard.aligns[name.index()].max(1));
                shard_base[osec_i][sh] = base;
                osec.size = base + shard.sizes[name.index()];
            }
        }
        if outsecs.secs[osec_i].size > u32::MAX as u64 {
            return Err(bald_error::unsupported(format!(
                "merged output section {} is larger than 4 GiB",
                String::from_utf8_lossy(&outsecs.secs[osec_i].name)
            )));
        }
    }

    if let Some((id, size, alignment)) = small_tail {
        bald_layout_section_init::append_tail(&mut outsecs.secs, placements, id, size, alignment);
    }
    // Preserve the workers' output-ordered streams for consecutive writes.
    let mut merge_writes = MergeWritePlanBuilder::new(noutsec);
    for (sh, shard) in shards.into_iter().enumerate() {
        let Some(by_name) = shard.writes else {
            continue;
        };
        for (ni, writes) in by_name.into_iter().enumerate() {
            if writes.is_empty() {
                continue;
            }
            let outsec = osec_of[ni];
            let base = shard_base[outsec.index()][sh] as u32;
            merge_writes.push_rebased(outsec, writes, base, outsecs.secs[outsec].size)?;
        }
    }

    // Rebase each ordinary table's shard-local offsets in place. A giant
    // link's deferred (debug-string) tables are instead expanded from their
    // scan-order results on first use: relocation apply, in the parallel
    // write, rather than this barrier. Deferred names are unallocated, so
    // fragment GC never compacts them.
    frag_tables.par_iter_mut().zip(&frag_table_sections).enumerate().for_each(|(table, (frags, &si))| {
        if deferred[table] {
            return;
        }
        let bases = shard_base[sec_out[si.index()].index()].map(|base| base as u32);
        // One giant table (a link's .rodata.str) would otherwise run alone.
        frags.par_iter_mut().with_min_len(1 << 14).for_each(|f| f.out_off += bases[usize::from(f.shard)]);
    });
    let results: Option<&'link [u32]> = (deferred.iter().any(|&d| d)).then(|| &storage.retain(results)[..]);
    let finish_table = |(table, (frags, &si)): (usize, (&'link mut [MergeFrag], &MergeInputId))| {
        let Some(results) = results.filter(|_| deferred[table]) else {
            return FinishedTable::Eager(frags);
        };
        let bases = shard_base[sec_out[si.index()].index()].map(|base| base as u32);
        let scan = scanned[si.index()];
        let order = orders[si.index()];
        let results = &results[result_start[table]..result_start[table + 1]];
        let first = first_result::<SHARDS, OFFSETS>(scan, results, bases);
        let finish = move || match order {
            Some(order) => {
                let (frags, radix) =
                    expand_ordered::<SHARDS, OFFSETS>(storage, scan, order, results, bases, compact_merge_radix);
                (frags, Some(radix))
            }
            None => (&*expand_results::<SHARDS, OFFSETS>(storage, scan, results, bases), None),
        };
        // SAFETY: the validated nonempty scan expands to scan.0.len()
        // fragments; expand_ordered builds its radix from those same
        // offsets and indices. Metadata teardown does not read input.
        FinishedTable::Lazy(unsafe { storage.retain_borrowed(LazyFrags::new(scan.0.len(), first, finish)) })
    };
    // Only a giant link's deferred tables have per-table work to spread.
    let tables: Vec<FinishedTable<'link>> = if results.is_some() {
        frag_tables.into_par_iter().zip(&frag_table_sections).enumerate().map(finish_table).collect()
    } else {
        frag_tables.into_iter().zip(&frag_table_sections).enumerate().map(finish_table).collect()
    };

    // Rebuild only GC-remapped names; wholly-live streams are already retained.
    for (si, &rep) in representatives.iter().enumerate() {
        let section = merge_inputs[si];
        placements[section.file().index()][section.section().index()]
            .set_merge_map(MergeMapId::from_usize_unchecked(merge.len()));
        debug_assert_eq!(sec_out[si], sec_out[rep.index()]);
        let owner = rep.index() == si;
        merge.push(match tables[frag_table_of[si].index()] {
            FinishedTable::Eager(frags) if owner => FragMap::new(storage, sec_out[si], frags, compact_merge_radix),
            FinishedTable::Eager(frags) => FragMap::alias(storage, sec_out[si], frags, compact_merge_radix),
            FinishedTable::Lazy(frags) => FragMap::lazy(storage, sec_out[si], frags, compact_merge_radix, owner),
        });
    }
    Ok((many_merge_frags, merge_writes.finish()))
}
