//! Live and discarded relocation references used by undefined-symbol diagnostics.
use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE};
use bald_input_types::{FileRef, GlobalId};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Inputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub file_globals: &'a [&'link mut [GlobalId]],
    pub globals: &'a [bald_resolve_types::Global<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub candidate: &'a [u8],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub ld_lld: bool,
    pub need_dead: bool,
    pub debug: bald_layout_bin_names::DebugOutput,
}

pub fn collect(inputs: Inputs<'_, '_>) -> (FxHashMap<GlobalId, usize>, FxHashSet<GlobalId>) {
    // Discarded references only excuse a hidden or protected candidate, and
    // only non-allocated sections (debug information above all) hold most
    // relocations of a debug link. Skip those unless one can matter.
    let need_dead = inputs.need_dead;
    let has_discarded = inputs.discarded.iter().any(Option::is_some);
    let noload = inputs
        .script
        .filter(|script| bald_layout_script_flags::may_discard_relocations(script));
    // ld.lld never reports a symbol named only by an R_*_NONE (type 0 on
    // every machine), such as ARM exidx's `__aeabi_unwind_cpp_pr0` marker.
    let skip_none = inputs.ld_lld;
    let per_file: Vec<(Vec<GlobalId>, Vec<GlobalId>)> = inputs
        .files
        .par_iter()
        .enumerate()
        .map(|(file_index, object)| {
            let (mut live, mut dead_refs) = (Vec::new(), Vec::new());
            // A file whose symbol table names no candidate can't reference one.
            if !inputs.file_globals[file_index]
                .iter()
                .any(|global| inputs.candidate[global.index()] != 0)
            {
                return (live, dead_refs);
            }
            for section in 0..object.sections.len() {
                let sh = &object.sections[section];
                let stripped = sh.sh_flags & SHF_ALLOC == 0
                    && !bald_layout_bin_names::name_irrelevant_type(sh.sh_type)
                    && matches!(
                        bald_layout_bin_names::section_disposition(
                            sh,
                            object.section_name(sh),
                            inputs.debug,
                            inputs.ld_lld
                        ),
                        bald_layout_bin_names::SectionDisposition::Dropped
                    );
                let unallocated = stripped
                    || sh.sh_flags & SHF_EXCLUDE != 0
                    || (inputs.ld_lld && sh.sh_flags & SHF_ALLOC == 0)
                    || noload.is_some_and(|script| {
                        bald_layout_script_flags::input_relocations_discarded(
                            script,
                            object.origin.source(object.name),
                            object.section_name(sh),
                            sh.sh_flags,
                        )
                    });
                if unallocated && !need_dead {
                    continue;
                }
                let dead = unallocated
                    || inputs.discarded[file_index]
                        .as_ref()
                        .is_some_and(|mask| mask[section]);
                let Ok(relocations) = object.relas_for(section) else {
                    continue;
                };
                let dead = dead
                    || has_discarded && {
                        let name = object.section_name(sh);
                        if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
                            false
                        } else {
                            let ranges = bald_eh_frame_live::collected_ranges(
                                object,
                                section,
                                relocations,
                                |symbol| {
                                    bald_eh_frame_policy::section_target_from(
                                        inputs.files,
                                        inputs.globals,
                                        inputs.file_globals,
                                        bald_input_types::FileId::from_usize_unchecked(file_index),
                                        symbol as u32,
                                    )
                                    .is_some_and(
                                        |(target, _)| {
                                            inputs
                                                .discarded
                                                .get(target.file().index())
                                                .and_then(Option::as_ref)
                                                .and_then(|mask| mask.get(target.section().index()))
                                                .copied()
                                                .unwrap_or(false)
                                        },
                                    )
                                },
                            );
                            object.section_bytes(section).is_ok_and(|bytes| {
                                bald_eh_frame_live::all_records_dead(bytes, &ranges)
                            })
                        }
                    };
                let mut lld_dead = None;
                for relocation in relocations {
                    let symbol = bald_input_types::SymbolId::from_u32(relocation.sym()).index();
                    if symbol >= object.first_global
                        && !(skip_none && relocation.rtype() == 0)
                        && let Some(&global) =
                            inputs.file_globals[file_index].get(symbol - object.first_global)
                        && match inputs.candidate[global.index()] {
                            0 => false,
                            1 => true,
                            _ => !object.symbols[symbol].is_undef(),
                        }
                    {
                        let dead_record = inputs.ld_lld && !dead && {
                            let name = object.section_name(sh);
                            if name == b".eh_frame" || name.starts_with(b".eh_frame.") {
                                let ranges = lld_dead.get_or_insert_with(|| {
                                    bald_eh_frame_live::dead_ranges(
                                        object,
                                        section,
                                        relocations,
                                        |symbol| {
                                            bald_eh_frame_policy::dead_target(
                                                inputs.files,
                                                inputs.globals,
                                                inputs.file_globals,
                                                bald_input_types::FileId::from_usize_unchecked(
                                                    file_index,
                                                ),
                                                symbol as u32,
                                                true,
                                                |target| {
                                                    inputs
                                                        .discarded
                                                        .get(target.file().index())
                                                        .and_then(Option::as_ref)
                                                        .and_then(|mask| {
                                                            mask.get(target.section().index())
                                                        })
                                                        .copied()
                                                        .unwrap_or(false)
                                                },
                                            )
                                        },
                                    )
                                });
                                let offset = relocation.r_offset;
                                let at = ranges.partition_point(|range| range.end <= offset);
                                ranges.get(at).is_some_and(|range| range.contains(&offset))
                            } else {
                                false
                            }
                        };
                        if dead || dead_record {
                            dead_refs.push(global);
                        } else {
                            live.push(global);
                        }
                    }
                }
            }
            (live, dead_refs)
        })
        .collect();
    // Each referenced candidate's first referencing file.
    let mut referenced: FxHashMap<GlobalId, usize> = FxHashMap::default();
    let mut discarded_references: FxHashSet<GlobalId> = FxHashSet::default();
    for (file, (live, dead_refs)) in per_file.into_iter().enumerate() {
        for global in live {
            referenced.entry(global).or_insert(file);
        }
        discarded_references.extend(dead_refs);
    }
    (referenced, discarded_references)
}
