//! Resolve only named merge targets, then filter the compact live GC graph.
use bald_elf_types::STT_SECTION;
use bald_gc_edges::merge::MergeRoot;
use bald_gc_pre::GcPre;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;

pub fn collect(
    pre: &GcPre<'_>,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    discarded: &[Option<Vec<bool>>],
    target: impl Fn(usize, usize) -> Option<InputSectionId> + Sync,
) -> Vec<MergeRoot> {
    if !files.iter().any(|file| file.has_merge_symbol) {
        return Vec::new();
    }
    let per_file: Vec<Vec<MergeRoot>> = files
        .par_iter()
        .enumerate()
        .map(|(file, object)| {
            let mut roots = Vec::new();
            let mut eligible = Vec::new();
            let mut bits = Vec::new();
            let mut raw_fallback = false;
            let mut dense = 0;
            let global_merge = |input: usize| -> Option<(GlobalId, bool)> {
                let global =
                    *resolution.file_globals[file].get(input.checked_sub(object.first_global)?)?;
                let Definition::Section(origin) = resolution.globals[global.index()].def else {
                    return None;
                };
                let owner = files[origin.file.index()];
                let section = owner.sym_real_section(origin.sym.index())?;
                owner.sec_class[section.index()].merge().then_some((
                    global,
                    owner.symbols[origin.sym.index()].sym_type() == STT_SECTION,
                ))
            };
            for (word, &referenced) in pre.referenced[file].iter().enumerate() {
                let mut remaining = referenced;
                while remaining != 0 {
                    let input = word * 64 + remaining.trailing_zeros() as usize;
                    remaining &= remaining - 1;
                    if target(file, dense).is_some_and(|section| {
                        let owner = files[section.file().index()];
                        owner.sec_class[section.section().index()].merge()
                    }) && let Some((global, section_symbol)) = global_merge(input)
                    {
                        if section_symbol {
                            raw_fallback = true;
                        } else {
                            if bits.is_empty() {
                                bits.resize(
                                    (*pre.rank[file].last().unwrap_or(&0) as usize).div_ceil(64),
                                    0u64,
                                );
                            }
                            bits[dense / 64] |= 1u64 << (dense % 64);
                            eligible.push((dense, global));
                        }
                    }
                    dense += 1;
                }
            }
            let graph = pre.per_file[file];
            for (source, range) in graph.offsets().windows(2).enumerate() {
                if !object.sec_class[source].alloc()
                    || discarded[file].as_ref().is_some_and(|mask| mask[source])
                {
                    continue;
                }
                let class = object.sec_class[source];
                let unwind = class.gc_name().map_or_else(
                    || {
                        let name = object.section_name(&object.sections[source]);
                        name == b".eh_frame"
                            || name.starts_with(b".eh_frame.")
                            || name == b".sframe"
                    },
                    |(_, eh, sf)| eh || sf,
                );
                if unwind {
                    // Unwind records deliberately have no ordinary global graph
                    // edges. Preserve their conservative raw-root semantics only.
                    match object.relas_for(source) {
                        Ok(relocations) => {
                            for relocation in relocations {
                                if let Some((global, section_symbol)) =
                                    global_merge(relocation.sym() as usize)
                                {
                                    if section_symbol {
                                        raw_fallback = true;
                                    } else {
                                        roots.push(MergeRoot::global(
                                            InputSectionId::from_usize_unchecked(file, source),
                                            global,
                                        ));
                                    }
                                }
                            }
                        }
                        Err(_) => raw_fallback = true,
                    }
                    continue;
                }
                if bits.is_empty() {
                    continue;
                }
                for edge in &graph.edges()[range[0] as usize..range[1] as usize] {
                    if let Some(index) = edge.global_index()
                        && bits
                            .get(index / 64)
                            .is_some_and(|word| word & (1 << (index % 64)) != 0)
                        && let Ok(at) = eligible.binary_search_by_key(&index, |&(index, _)| index)
                    {
                        roots.push(MergeRoot::global(
                            InputSectionId::from_usize_unchecked(file, source),
                            eligible[at].1,
                        ));
                    }
                }
            }
            if raw_fallback {
                roots.push(MergeRoot::global_scan(FileId::from_usize_unchecked(file)));
            }
            roots
        })
        .collect();
    bald_parallel_write::par_flatten(per_file)
}
