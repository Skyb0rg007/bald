//! Classification fold and placement scatter for binary layout.

mod parallel;
mod serial;
mod zero_to_bss;

use anyhow::Result;
use bald_input_storage::LinkStorage;

use bald_input_types::FileRef;
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_merge_dedup::Prescanned;
use bald_layout_bin_types::BinCore;
use bald_layout_placement::Deletions;

#[derive(Clone, Copy)]
pub struct BinOptions<'a> {
    pub debug: bald_layout_bin_names::DebugOutput,
    pub execstack: Option<bool>,
    pub relocatable: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub unique: Option<&'a bald_version_script::Pattern>,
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

/// Merge work already prepared before binary layout. Pipeline scans remain
/// distinct from completed deduplication so the ordinary scan/fold overlap
/// is preserved while reusing archive parsing's fragment tables.
#[expect(
    clippy::large_enum_variant,
    reason = "single-use phase handoff preserves inline ownership; this enum is never collected"
)]
pub enum MergePreparation<'a, 'link> {
    Deduplicated(Prescanned<'link>),
    Pipeline {
        loaded_indices: &'a [usize],
        scans: &'a bald_layout_bin_merge_scan::MergePipeline<'link>,
    },
    /// No merge work at all: relaxation re-bins only to learn where its
    /// shrunken code lands, and keeps every other placement (see
    /// `bald_layout_bin_types::Bin::graft_code`).
    Skip,
}

/// Classify input sections, fold them into output sections, and scatter their
/// final placements. Large ordinary links use the parallel implementation;
/// small, relocatable, `--unique` and `-z keep-text-section-prefix` links use
/// the serial one, the only one that names output sections other than by
/// the fixed rule every ordinary link follows.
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
    let mut core =
        if !opts.relocatable && parallel && opts.unique.is_none() && !opts.keep_text_section_prefix
        {
            parallel::bin(
                storage, cache, files, discarded, opts, deletions, pre, prescanned,
            )
        } else {
            serial::bin(storage, files, discarded, opts, deletions)
        }?;
    // A script places sections itself; its output sections stay whole.
    if opts.zero_to_bss && opts.script.is_none() {
        zero_to_bss::split_nobits(&mut core, files, deletions);
    }
    Ok(core)
}
