//! Classification fold and placement scatter for binary layout.

mod parallel;
mod serial;

use anyhow::Result;
use bald_input_storage::LinkStorage;

use bald_input_types::FileRef;
use bald_layout_bin_classify::{PreClass, PreSec};
use bald_layout_bin_merge_dedup::Prescanned;
use bald_layout_bin_types::BinCore;
use bald_layout_placement::Deletions;

#[derive(Clone, Copy)]
pub struct BinOptions<'a> {
    pub debug: bald_layout_bin_names::DebugOutput,
    pub notes: bald_layout_bin_names::NotePolicy,
    pub mode: LinkMode,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub unique: Option<&'a bald_symbol_pattern::Pattern>,
    pub unique_orphans: bool,
    pub incremental: bool,
    pub page_size: u64,
    /// `--zero-to-bss` converted some input sections to NOBITS.
    pub zero_to_bss: bool,
    /// `--relocatable-merge-sections`: `-r` bins by output-section name.
    pub relocatable_merge_sections: bool,
    /// `-z keep-text-section-prefix`: `.text.hot.*` and its siblings name
    /// output sections of their own.
    pub keep_text_section_prefix: bool,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 32] = [(); std::mem::size_of::<BinOptions<'static>>()];

/// Output kind and driver personality occupy one byte in core options.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum LinkMode {
    Gnu,
    GnuRelocatable,
    Lld,
    LldRelocatable,
}
impl LinkMode {
    pub fn new(relocatable: bool, lld: bool) -> Self {
        match (relocatable, lld) {
            (false, false) => Self::Gnu,
            (true, false) => Self::GnuRelocatable,
            (false, true) => Self::Lld,
            (true, true) => Self::LldRelocatable,
        }
    }
    pub fn relocatable(self) -> bool {
        matches!(self, Self::GnuRelocatable | Self::LldRelocatable)
    }
    pub fn lld(self) -> bool {
        matches!(self, Self::Lld | Self::LldRelocatable)
    }
}

/// Prepared merge work; pipeline scans retain scan/fold overlap and archive reuse.
#[expect(
    clippy::large_enum_variant,
    reason = "single-use phase handoff preserves inline ownership; this enum is never collected"
)]
pub enum MergePreparation<'a, 'link> {
    /// With `MergeGc`, fragment liveness is computed beside packing.
    Deduplicated(Prescanned<'link>, Option<MergeGc<'a, 'link>>),
    /// Deduplicated work the caller attaches after binning.
    Deferred,
    Pipeline {
        loaded_indices: &'a [usize],
        scans: &'a bald_layout_bin_merge_scan::MergePipeline<'link>,
    },
    /// Relaxation re-bins code only; see `Bin::graft_code` for other placements.
    Skip,
}

/// What merge-fragment GC reads beyond the prescanned dedup.
#[derive(Clone, Copy)]
pub struct MergeGc<'a, 'link> {
    pub resolution: &'a bald_resolve_types::Resolution<'link>,
    pub merge_roots: Option<&'a [bald_layout_merge_types::MergeRoot]>,
}

/// Classify, fold, and scatter placements. Large ordinary links bin in
/// parallel; small, relocatable, and --unique links bin serially.
#[expect(
    clippy::too_many_arguments,
    reason = "the binning phase boundary has eight independent narrow inputs"
)]
pub fn bin_core<'link>(
    storage: &'link LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_>,
    deletions: &Deletions,
    pre: Option<PreClass<'link>>,
    prescanned: Option<MergePreparation<'_, 'link>>,
) -> Result<BinCore<'link>> {
    let total_sections: usize = files.iter().map(|object| object.sections.len()).sum();
    let parallel = bald_performance_policy::merge::PRODUCTION.parallel_bin(total_sections);
    // `--unique`, with a pattern or bare, is a serial-walk policy: the
    // parallel packer names chunks by output name alone.
    let unique = opts.unique.is_some() || opts.unique_orphans;
    let mut core = if !opts.mode.relocatable() && parallel && !unique {
        match (prescanned, pre) {
            (Some(MergePreparation::Deduplicated(mut ps, Some(gc))), Some(pre)) => {
                // GC only reads dropped identity (classification, discard mask,
                // property/attributes), so it runs beside packing.
                let placed = placed_sections(files, discarded, &pre);
                let context = bald_layout_bin_merge_finish::MergeDedupContext {
                    storage,
                    files,
                    resolution: gc.resolution,
                    gc_sections: true,
                    script: opts.script,
                    merge_inputs: &ps.merge_inputs,
                    merge_roots: gc.merge_roots,
                };
                let dropped = |file: usize, section: usize| !placed[file][section];
                let (core, live) = rayon::join(
                    || {
                        let prescanned = Some(MergePreparation::Deferred);
                        parallel::bin(
                            storage,
                            cache,
                            files,
                            discarded,
                            opts,
                            deletions,
                            Some(&pre),
                            prescanned,
                        )
                    },
                    || {
                        bald_layout_bin_merge_finish::gc_prescanned(
                            &mut ps.dedup,
                            context,
                            &dropped,
                        )
                    },
                );
                let mut core = core?;
                debug_assert_eq!(core.merge_inputs, ps.merge_inputs);
                core.merge_gc = Some(live?);
                core.prescanned = Some(ps.dedup);
                Ok(core)
            }
            // Classification supplies merge inputs, so scan/dedup run beside
            // packing (Godot release: 2 ms off resolve's longer arm).
            (prescanned @ (None | Some(MergePreparation::Pipeline { .. })), Some(pre)) => {
                let pipeline = match prescanned {
                    Some(MergePreparation::Pipeline {
                        loaded_indices,
                        scans,
                    }) => Some((loaded_indices, scans)),
                    _ => None,
                };
                let deferred = Some(MergePreparation::Deferred);
                let (core, ps) = rayon::join(
                    || {
                        parallel::bin(
                            storage,
                            cache,
                            files,
                            discarded,
                            opts,
                            deletions,
                            Some(&pre),
                            deferred,
                        )
                    },
                    || {
                        bald_layout_bin_merge_dedup::prescan_merge_with(
                            storage, cache, files, &pre, pipeline,
                        )
                    },
                );
                let mut core = core?;
                let ps = ps?;
                debug_assert_eq!(core.merge_inputs, ps.merge_inputs);
                core.prescanned = Some(ps.dedup);
                Ok(core)
            }
            (prescanned, pre) => parallel::bin(
                storage,
                cache,
                files,
                discarded,
                opts,
                deletions,
                pre.as_ref(),
                prescanned,
            ),
        }
    } else {
        let mut core = if files
            .last()
            .is_some_and(|file| file.common_storage.is_some())
        {
            serial::bin::<true>(storage, files, discarded, opts, deletions)?
        } else {
            serial::bin::<false>(storage, files, discarded, opts, deletions)?
        };
        // ICF also observes exact merge placements on small links. Carry
        // that prescan into serial layout instead of deduplicating twice.
        if let Some(MergePreparation::Deduplicated(ps, _)) = prescanned {
            anyhow::ensure!(
                core.merge_inputs == ps.merge_inputs,
                "merge inputs changed after ICF"
            );
            core.prescanned = Some(ps.dedup);
        }
        Ok(core)
    }?;
    // A script places sections itself; its output sections stay whole.
    if opts.zero_to_bss && opts.script.is_none() {
        bald_layout_zero_to_bss::split_nobits(&mut core, files, deletions);
    }
    Ok(core)
}

/// Per file: which sections packing will place (not `DROPPED`).
fn placed_sections(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    pre: &PreClass<'_>,
) -> Vec<Vec<bool>> {
    use rayon::prelude::*;
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mut placed = vec![false; obj.sections.len()];
            let mask = discarded[fi].as_deref();
            for (shndx, class) in pre.per_file[fi].active.iter() {
                placed[shndx] = !mask.is_some_and(|mask| mask[shndx])
                    && matches!(class, PreSec::Merge | PreSec::EhFrame | PreSec::Place(_));
            }
            placed
        })
        .collect()
}
