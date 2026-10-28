//! Parallel classify/fold/scatter implementation.
use crate::{BinOptions, MergePreparation};
use anyhow::{Context, Result};
use bald_arithmetic::checked_align_up_pow2 as align_up;
use bald_elf_types::SHT_NOBITS;
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_layout_bin_chunks::SecClass;
use bald_layout_bin_classify::{FileBin, PreClass, classify_file, pack_file};
use bald_layout_bin_merge_dedup::{PreDedup, record_and_dedup};
use bald_layout_bin_merge_scan::{
    scan_merge_sections_dispatch, scan_merge_sections_dispatch_pipelined,
};
use bald_layout_bin_names::{incremental_pad_eligible, incremental_slot};
use bald_layout_bin_script::{Contrib, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_script_types::OutSecs;
use rayon::prelude::*;
const SEC_CACHE_BITS: u32 = 6;
const SEC_CACHE_SLOTS: usize = 1 << SEC_CACHE_BITS;
#[expect(
    clippy::too_many_arguments,
    reason = "the parallel phase boundary has eight independent narrow inputs"
)]
#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn bin<'link>(
    storage: &'link LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
    pre: Option<&PreClass<'link>>,
    prescanned_in: Option<MergePreparation<'_, 'link>>,
) -> Result<BinCore<'link>> {
    let strip_debug = opts.debug;
    let execstack = opts.notes.execstack();
    let script = opts.script;
    let orphan_classes =
        script.map(|sc| bald_layout_script_flags::orphans::Classes::new(sc, files, discarded));
    let mut outsecs = OutSecs::default();
    let bindings = bald_layout_script_types::ScriptBindings::new(opts.script);
    let mut merge_inputs = Vec::new();
    let mut property_inputs = Vec::new();
    let mut riscv_attribute_inputs = Vec::new();
    let mut priority_inputs = Vec::new();
    let mut link_order_inputs = Vec::new();
    let mut link_warnings = Vec::new();
    // Classify files in parallel, fold chunks in input order, then scatter placements.
    let file_bins: Vec<&'link mut FileBin<'link>> = match pre {
        // Classified earlier; only the packing runs here, against the current discard masks, which may include gc-sections' additions.
        Some(p) => par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
            let pf = p.per_file[fi];
            pack_file(
                storage,
                FileId::from_usize_unchecked(fi),
                obj,
                script,
                pf,
                discarded[fi].as_deref(),
                deletions,
                opts.incremental,
            )
        }))?,
        None => par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
            classify_file(
                storage,
                FileId::from_usize_unchecked(fi),
                obj,
                discarded[fi].as_deref(),
                strip_debug,
                deletions,
                opts.incremental,
                script,
                opts.naming(),
            )
        }))?,
    };
    let stack_exec = execstack.unwrap_or_else(|| file_bins.iter().any(|fb| fb.stack_exec));
    // Merge scanning overlaps the serial fold, which reads none of its inputs.
    let mut maximum_file_names = 0;
    for (fi, fb) in file_bins.iter().enumerate() {
        maximum_file_names = maximum_file_names.max(fb.chunks.as_slice().len());
        let file = FileId::from_usize_unchecked(fi);
        for &shndx in fb.merge_secs {
            merge_inputs.push(InputSectionId::new(file, shndx));
        }
        priority_inputs.extend(
            fb.priority_secs
                .iter()
                .map(|&shndx| InputSectionId::new(file, shndx)),
        );
        link_order_inputs.extend(
            fb.link_order_secs
                .iter()
                .map(|&shndx| InputSectionId::new(file, shndx)),
        );
        link_warnings.extend(
            fb.warning_secs
                .iter()
                .filter(|(section, _)| {
                    !discarded[fi]
                        .as_deref()
                        .is_some_and(|mask| mask[section.index()])
                })
                .map(|&(_, warning)| warning),
        );
    }
    if script.is_none()
        && bald_performance_policy::merge::PRODUCTION.reserve_outputs(maximum_file_names)
    {
        // With no script, chunk keys differ only by name. This live per-file maximum is a lower bound on the final unique output-name count.
        // Keep Vec's normal power-of-two capacity so later growth is unchanged.
        outsecs.secs.reserve(maximum_file_names.next_power_of_two());
        outsecs.by_name.reserve(maximum_file_names);
    }
    // Fold chunks in file order. A fixed pointer cache resolves canonical
    // names without hashing; per-file custom names never recur in it.
    let mut has_eh_frame = false;
    let mut chunk_places: Vec<&'link mut [(OutputSectionId, u64)]> =
        Vec::with_capacity(files.len());
    let mut fold_chunks = |scripted: bool| -> Result<()> {
        let mut sec_cache: [(usize, usize, OutputSectionId); SEC_CACHE_SLOTS] =
            [(0, 0, OutputSectionId::from_u32(0)); SEC_CACHE_SLOTS];
        for (fi, fb) in file_bins.iter().enumerate() {
            let chunks = fb.chunks.as_slice();
            let places = storage
                .with_arena(|arena| arena.slice_zeroed::<(OutputSectionId, u64)>(chunks.len()));
            for (ci, c) in chunks.iter().enumerate() {
                let key = (c.name.as_ptr() as usize, c.name.len());
                let slot =
                    key.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (usize::BITS - SEC_CACHE_BITS);
                let e = &mut sec_cache[slot];
                let idx = if scripted
                    && let Some(command) = c.rank.spec().and_then(|spec| bindings.command(spec))
                {
                    outsecs.get_script_sec(c.name, c.first_flags, c.sh_type, command)
                } else if (e.0, e.1) == key && {
                    let previous = &outsecs.secs[e.2];
                    bald_layout_section_init::same_class(
                        previous.flags,
                        previous.sh_type,
                        c.first_flags,
                        c.sh_type,
                        opts.mode.lld(),
                    )
                } {
                    e.2
                } else {
                    let idx = match &orphan_classes {
                        Some(classes) => classes.section(
                            &mut outsecs,
                            c.name,
                            c.first_flags,
                            c.sh_type,
                            opts.mode.lld(),
                        ),
                        None => {
                            outsecs.get_sec_for(c.name, c.first_flags, c.sh_type, opts.mode.lld())
                        }
                    };
                    *e = (key.0, key.1, idx);
                    idx
                };
                let osec = &mut outsecs.secs[idx];
                osec.inputs.add_ordinary();
                osec.flags |= c.wx;
                if osec.sh_type == SHT_NOBITS && c.sh_type != SHT_NOBITS {
                    osec.sh_type = c.sh_type;
                }
                osec.align = osec.align.max(c.align);
                osec.size = align_up(osec.size, c.align)
                    .context("output section alignment overflows u64")?;
                places[ci] = (idx, osec.size);
                osec.size = osec
                    .size
                    .checked_add(c.size)
                    .context("output section size overflows u64")?;
            }
            chunk_places.push(places);
            has_eh_frame |= fb.has_eh_frame;
            // Side-band inputs retain file order; merge inputs precede the fold.
            for &shndx in fb.special_secs {
                let shndx = shndx.index();
                match fb.classes[shndx].get() {
                    SecClass::Property => {
                        property_inputs.push(InputSectionId::from_usize_unchecked(fi, shndx));
                    }
                    SecClass::RiscvAttrs => {
                        riscv_attribute_inputs
                            .push(InputSectionId::from_usize_unchecked(fi, shndx));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    };
    let mut fold = || match script {
        None => fold_chunks(false),
        Some(_) => fold_chunks(true),
    };
    let prescanned: Option<PreDedup<'link>> = match prescanned_in {
        Some(MergePreparation::Skip | MergePreparation::Deferred) => {
            fold()?;
            None
        }
        Some(MergePreparation::Deduplicated(ps, _)) => {
            // Computed concurrently with the gc mark from the same classification, so the merge-input lists must agree.
            debug_assert_eq!(ps.merge_inputs, merge_inputs);
            fold()?;
            Some(ps.dedup)
        }
        pipeline => {
            let (folded, r) = rayon::join(fold, || match pipeline {
                Some(MergePreparation::Pipeline {
                    loaded_indices,
                    scans,
                }) => scan_merge_sections_dispatch_pipelined(
                    storage,
                    cache.read(),
                    files,
                    &merge_inputs,
                    loaded_indices,
                    scans,
                ),
                _ => scan_merge_sections_dispatch(storage, cache.read(), files, &merge_inputs),
            });
            folded?;
            // Dedup here too: bin_core runs inside resolve's window on non-gc links, keeping it off layout's critical path.
            Some(record_and_dedup(
                storage,
                cache,
                files,
                &merge_inputs,
                r?,
                opts.naming(),
            )?)
        }
    };

    if !opts.mode.lld()
        && script.is_none()
        && files.iter().any(|file| file.name_flags.text_groups())
    {
        bald_layout_bin_classify::gnu_text::place(
            &file_bins,
            &mut chunk_places,
            &mut outsecs.secs,
        )?;
    }
    // Pass C: final placements per file (parallel scatter).
    let placements = files
        .par_iter()
        .enumerate()
        .map(|(fi, _)| {
            let fb = &file_bins[fi];
            let places = &chunk_places[fi];
            // Zeroed is all DROPPED: sections never visited below stay on untouched pages.
            let out = storage.with_arena(|arena| arena.slice_zeroed::<Placement>(fb.classes.len()));
            let placement = |class: SecClass| match class {
                SecClass::Dropped | SecClass::Property | SecClass::RiscvAttrs => Placement {
                    out_sec: DROPPED,
                    offset: 0,
                },
                SecClass::Merge => Placement {
                    out_sec: MERGE_SEC,
                    offset: 0,
                },
                SecClass::EhFrame => Placement {
                    out_sec: EH_FRAME_SEC,
                    offset: 0,
                },
                SecClass::Normal { chunk, rel } => {
                    let (idx, base) = places[chunk.index()];
                    Placement {
                        out_sec: idx.into(),
                        offset: base + rel as u64,
                    }
                }
            };
            if let Some(active) = fb.active_secs {
                for (shndx, _) in active.iter() {
                    out[shndx] = placement(fb.classes[shndx].get());
                }
            } else {
                for (shndx, &class) in fb.classes.iter().enumerate() {
                    out[shndx] = placement(class.get());
                }
            }
            out
        })
        .collect();
    // Collect named contributions in parallel before the serial body replay.
    let script_plans = match script {
        None => Vec::new(),
        Some(sc) => {
            let named: rustc_hash::FxHashSet<OutputSectionId> = outsecs
                .secs
                .iter()
                .enumerate()
                .filter(|(_, o)| sc.output(&o.name).is_some())
                .map(|(i, _)| OutputSectionId::from_usize_unchecked(i))
                .collect();
            let per_file: Vec<Vec<Contrib<'link>>> = files
                .par_iter()
                .enumerate()
                .map(|(fi, obj)| {
                    let fb = &file_bins[fi];
                    let places = &chunk_places[fi];
                    // At most one entry per visited section; sizing avoids allocator-dependent regrowth copies.
                    let visited = fb.active_secs.map_or(fb.classes.len(), |a| a.iter().len());
                    let mut out = Vec::with_capacity(visited);
                    let mut visit = |shndx: usize| {
                        let SecClass::Normal { chunk, .. } = fb.classes[shndx].get() else {
                            return;
                        };
                        let (out_sec, _) = places[chunk.index()];
                        if !named.contains(&out_sec) {
                            return;
                        }
                        let c = &fb.chunks.as_slice()[chunk.index()];
                        let shdr = &obj.sections[shndx];
                        let (sec_size, align) = obj.section_geometry(shndx);
                        let sec_size = sec_size
                            - deletions.total(InputSectionId::from_usize_unchecked(fi, shndx));
                        let advance = if opts.incremental
                            && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, c.name)
                        {
                            incremental_slot(sec_size)
                        } else {
                            sec_size
                        };
                        out.push(Contrib {
                            out_sec,
                            rank: c.rank,
                            name: obj.section_name(shdr),
                            section: InputSectionId::from_usize_unchecked(fi, shndx),
                            align,
                            advance,
                        });
                    };
                    match fb.active_secs {
                        Some(active) => {
                            for (shndx, _) in active.iter() {
                                visit(shndx);
                            }
                        }
                        None => {
                            for shndx in 0..fb.classes.len() {
                                visit(shndx);
                            }
                        }
                    }
                    out
                })
                .collect();
            let total: usize = per_file.iter().map(|v| v.len()).sum();
            let mut contribs: Vec<Contrib<'link>> = Vec::with_capacity(total);
            for v in &per_file {
                contribs.extend_from_slice(v);
            }
            apply_script_order(
                sc,
                &mut outsecs,
                &contribs,
                opts.page_size,
                files,
                &link_order_inputs,
                (
                    opts.mode.relocatable(),
                    opts.mode.lld(),
                    opts.notes
                        .generated()
                        .with_properties(!property_inputs.is_empty())
                        .with_attributes(files, &riscv_attribute_inputs),
                ),
            )?
        }
    };
    Ok(BinCore {
        outsecs,
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        link_warnings,
        has_eh_frame,
        prescanned,
        merge_gc: None,
    })
}
