//! Parallel classify/fold/scatter implementation.

use anyhow::Result;
use rayon::prelude::*;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::SHT_NOBITS;
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_layout_bin_chunks::SecClass;
use bald_layout_bin_classify::FileBin;
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_classify::classify_file;
use bald_layout_bin_classify::pack_file;
use bald_layout_bin_merge_dedup::{PreDedup, record_and_dedup};
use bald_layout_bin_merge_scan::scan_merge_sections_dispatch;
use bald_layout_bin_names::{incremental_pad_eligible, incremental_slot};
use bald_layout_bin_script::{Contrib, apply_script_order};
use bald_layout_bin_types::BinCore;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::DROPPED;
use bald_layout_placement::Deletions;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_script_types::OutSecs;

use crate::{BinOptions, MergePreparation};

const SEC_CACHE_BITS: u32 = 6;
const SEC_CACHE_SLOTS: usize = 1 << SEC_CACHE_BITS;

#[expect(
    clippy::too_many_arguments,
    reason = "the parallel phase boundary has eight independent narrow inputs"
)]
pub(super) fn bin<'link>(
    storage: &'link LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
    pre: Option<PreClass<'link>>,
    prescanned_in: Option<MergePreparation<'_, 'link>>,
) -> Result<BinCore<'link>> {
    let strip_debug = opts.debug;
    let execstack = opts.execstack;
    let script = opts.script;
    let mut outsecs = OutSecs::default();
    let mut merge_inputs = Vec::new();
    let mut property_inputs = Vec::new();
    let mut riscv_attribute_inputs = Vec::new();
    let mut priority_inputs = Vec::new();
    let mut link_order_inputs = Vec::new();
    let mut link_warnings = Vec::new();
    // --- Parallel binning. Pass A classifies every file independently,
    // packing placed sections into per-file, per-output-name chunks with
    // relative offsets. Pass B is a cheap serial fold in command-line
    // order — intern each chunk's name, merge flags, align the chunk base
    // — so output-section numbering and every offset are identical to a
    // fully serial walk. Pass C scatters the final placements per file.
    // A pre-computed classification (overlapped with resolve in main)
    // is only valid for the un-relaxed, un-gc'd first layout pass —
    // callers pass None otherwise.
    let file_bins: Vec<&'link mut FileBin<'link>> = match pre {
        // Pre-pass computed earlier (overlapped with resolve); only the
        // cheap chunk packing runs here, against the CURRENT discard
        // masks — which may now include gc-sections' additions.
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
                opts.keep_text_section_prefix,
            )
        }))?,
    };
    let stack_exec = execstack.unwrap_or_else(|| file_bins.iter().any(|fb| fb.stack_exec));

    // Merge inputs are known as soon as classification is (deterministic
    // file order), so the heavy merge-section scan can run CONCURRENTLY
    // with the serial chunk fold below — the fold reads none of it, and
    // draining the workers through a serial stretch was measured idle
    // time on every -g link.
    for (fi, fb) in file_bins.iter().enumerate() {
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

    // Serial fold: chunk bases, in file order. Chunk names are the
    // canonical `output_name` constants for almost every section, so a
    // pointer-identity cache resolves repeat names without touching
    // the by_name hash map — with thousands of files, hashing the same
    // dozen names per file was several percent of the link. The cache
    // is a fixed direct-mapped table, NOT a growing list: non-canonical
    // names (`.debug_*`, `.comment`, ...) have a distinct pointer per
    // file that never recurs, and appending each one made the old
    // linear scan quadratic — 15% of a 300-file C++ -g link.
    let mut sec_cache: [(usize, usize, OutputSectionId); SEC_CACHE_SLOTS] =
        [(0, 0, OutputSectionId::from_u32(0)); SEC_CACHE_SLOTS];
    let mut has_eh_frame = false;
    let mut chunk_places: Vec<&'link [(OutputSectionId, u64)]> = Vec::with_capacity(files.len());
    let fold = |outsecs: &mut OutSecs,
                chunk_places: &mut Vec<&'link [(OutputSectionId, u64)]>,
                property_inputs: &mut Vec<InputSectionId>,
                riscv_attribute_inputs: &mut Vec<InputSectionId>,
                has_eh_frame: &mut bool,
                sec_cache: &mut [(usize, usize, OutputSectionId); SEC_CACHE_SLOTS]| {
        for (fi, fb) in file_bins.iter().enumerate() {
            let chunks = fb.chunks.as_slice();
            let places = storage
                .with_arena(|arena| arena.slice_zeroed::<(OutputSectionId, u64)>(chunks.len()));
            for (ci, c) in chunks.iter().enumerate() {
                let key = (c.name.as_ptr() as usize, c.name.len());
                let slot =
                    key.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (usize::BITS - SEC_CACHE_BITS);
                let e = &mut sec_cache[slot];
                let idx = if (e.0, e.1) == key {
                    e.2
                } else {
                    let idx = outsecs.get_sec(c.name, c.first_flags, c.sh_type);
                    *e = (key.0, key.1, idx);
                    idx
                };
                let osec = &mut outsecs.secs[idx.index()];
                osec.flags |= c.wx;
                if osec.sh_type == SHT_NOBITS && c.sh_type != SHT_NOBITS {
                    osec.sh_type = c.sh_type;
                }
                osec.align = osec.align.max(c.align);
                osec.size = align_up(osec.size, c.align);
                places[ci] = (idx, osec.size);
                osec.size += c.size;
            }
            chunk_places.push(places);
            *has_eh_frame |= fb.has_eh_frame;
            // Side-band inputs, still gathered in deterministic file
            // order (merge inputs were collected before the fold).
            for &shndx in fb.special_secs {
                let shndx = shndx.index();
                match fb.classes[shndx] {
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
    };
    if let Some(MergePreparation::Deduplicated(ps)) = &prescanned_in {
        // Computed concurrently with the gc mark; both sides derive the
        // merge-input list identically from the classification pre-pass.
        // Fragment filtering happens only after this identity check.
        debug_assert_eq!(ps.merge_inputs, merge_inputs);
    }
    let prescanned: Option<PreDedup<'link>>;
    if let Some(MergePreparation::Skip) = prescanned_in {
        fold(
            &mut outsecs,
            &mut chunk_places,
            &mut property_inputs,
            &mut riscv_attribute_inputs,
            &mut has_eh_frame,
            &mut sec_cache,
        );
        prescanned = None;
    } else if let Some(MergePreparation::Deduplicated(ps)) = prescanned_in {
        fold(
            &mut outsecs,
            &mut chunk_places,
            &mut property_inputs,
            &mut riscv_attribute_inputs,
            &mut has_eh_frame,
            &mut sec_cache,
        );
        prescanned = Some(ps.dedup);
    } else {
        let ((), r) = rayon::join(
            || {
                fold(
                    &mut outsecs,
                    &mut chunk_places,
                    &mut property_inputs,
                    &mut riscv_attribute_inputs,
                    &mut has_eh_frame,
                    &mut sec_cache,
                )
            },
            || match prescanned_in {
                Some(MergePreparation::Pipeline {
                    loaded_indices,
                    scans,
                }) => bald_layout_bin_merge_scan::scan_merge_sections_dispatch_pipelined(
                    storage,
                    cache.read(),
                    files,
                    &merge_inputs,
                    loaded_indices,
                    scans,
                ),
                _ => scan_merge_sections_dispatch(storage, cache.read(), files, &merge_inputs),
            },
        );
        // Dedup here too: bin_core runs inside resolve's window on
        // non-gc links, so the whole content half of the merge phase
        // stays off layout's critical path.
        prescanned = Some(record_and_dedup(storage, cache, files, &merge_inputs, r?)?);
    }

    // Pass C: final placements per file (parallel scatter).
    let placements = files
        .par_iter()
        .enumerate()
        .map(|(fi, _)| {
            let fb = &file_bins[fi];
            let places = &chunk_places[fi];
            let out = storage.with_arena(|arena| {
                arena.slice(
                    fb.classes.len(),
                    Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                )
            });
            let placement = |_shndx: usize, class: SecClass| match class {
                SecClass::Dropped | SecClass::Property => Placement {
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
                SecClass::RiscvAttrs => Placement {
                    out_sec: DROPPED,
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
                    out[shndx] = placement(shndx, fb.classes[shndx]);
                }
            } else {
                for (shndx, &class) in fb.classes.iter().enumerate() {
                    out[shndx] = placement(shndx, class);
                }
            }
            out
        })
        .collect();
    // A script needs the contributions of the sections it named, in one
    // list, to replay each output section's body over them. The per-file
    // half is parallel; only the sort and the plan build are serial, and
    // both are proportional to what the script actually claimed.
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
                    let mut out = Vec::new();
                    let mut visit = |shndx: usize| {
                        let SecClass::Normal { chunk, .. } = fb.classes[shndx] else {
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
            // One allocation, one memcpy per file: `flatten().collect()`
            // cannot know the total and regrows a megabyte-scale buffer
            // several times on a link this size.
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
    })
}
