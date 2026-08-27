//! Classification fold and placement scatter for binary layout.

mod parallel;
mod serial;

use anyhow::Result;
use bald_input_storage::LinkStorage;

use bald_input_types::FileRef;
use bald_layout_bin_classify::PreClass;
use bald_layout_bin_merge_core::PARALLEL_BIN_SECTION_CUTOFF;
use bald_layout_bin_merge_dedup::Prescanned;
use bald_layout_bin_types::BinCore;
use bald_layout_options::Options;
use bald_layout_types::Deletions;

#[derive(Clone, Copy)]
pub struct BinOptions<'a, 'opts> {
    pub bin_path: bald_layout_options::BinPath,
    pub strip_debug: bool,
    pub execstack: Option<bool>,
    pub relocatable: bool,
    pub script: Option<&'opts bald_script_sections::Sections>,
    pub unique: Option<&'a bald_version_script::Pattern>,
    pub unique_orphans: bool,
    pub incremental: bool,
    pub page_size: u64,
}

/// Snapshot the binning controls at the boundary where the general linker
/// configuration enters this subsystem.
pub fn options<'a, 'opts>(opts: &'a Options<'opts>) -> BinOptions<'a, 'opts> {
    BinOptions {
        bin_path: opts.bin_path,
        strip_debug: opts.strip_debug,
        execstack: opts.execstack,
        relocatable: opts.relocatable,
        script: opts.script,
        unique: opts.unique.as_ref(),
        unique_orphans: opts.unique_orphans,
        incremental: opts.incremental,
        page_size: opts.page_size,
    }
}

/// Classify input sections, fold them into output sections, and scatter their
/// final placements. Large ordinary links use the parallel implementation;
/// small, relocatable, scripted, and `--unique` links use the serial one.
#[expect(
    clippy::too_many_arguments,
    reason = "the binning phase boundary has eight independent narrow inputs"
)]
pub fn bin_core<'link>(
    storage: &'link LinkStorage,
    cache: bald_input_cache_state::CacheRef<'link>,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    opts: BinOptions<'_, '_>,
    deletions: &Deletions,
    pre: Option<PreClass<'link>>,
    prescanned: Option<Prescanned<'link>>,
) -> Result<BinCore<'link>> {
    let total_sections: usize = files.iter().map(|object| object.sections.len()).sum();
    let parallel = match opts.bin_path {
        bald_layout_options::BinPath::Serial => false,
        bald_layout_options::BinPath::Parallel => true,
        bald_layout_options::BinPath::Automatic => total_sections >= PARALLEL_BIN_SECTION_CUTOFF,
    };
    if !opts.relocatable && parallel && opts.unique.is_none() {
        parallel::bin(
            storage, cache, files, discarded, opts, deletions, pre, prescanned,
        )
    } else {
        serial::bin(storage, files, discarded, opts, deletions)
    }
}
