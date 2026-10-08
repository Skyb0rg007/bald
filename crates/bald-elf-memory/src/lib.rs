use anyhow::Result;
use bald_args_common::{Input, InputKind};
use bald_elf_estimate::{InputEstimate, PrimedSizes, input_size_estimate};
use bald_input_types::FileRef;
use bald_output_policy::memory::{
    CompactPrepopulateRoute, ModerateGcProbe, PRODUCTION as MEMORY_POLICY,
};
use bald_output_prepopulate::LayoutPrepopulate;
use bald_pool_policy::PRODUCTION as POOL_POLICY;
use rayon::prelude::*;

/// Reuse compact first blocks for small RISC-V links and wide pools whose
/// estimated input bytes fit the aggregate first-block budget. Pricing only
/// total bytes makes many lightly loaded workers fault whole huge pages.
/// Substantial per-worker inputs retain the ordinary huge-page arena;
/// compiler-driver DSO links retain the correction for nominal `-l` sizes.
pub fn riscv_arena_seed(
    storage: &bald_input_storage::LinkStorage,
    inputs: &[Input<'_>],
    estimate: InputEstimate,
    workers: usize,
) -> Option<bald_input_storage::CompactArenaSeed> {
    const FIRST_BLOCK: usize = 512 * 1024;
    if estimate.small_dynamic_link
        || estimate.bytes.is_some_and(|bytes| {
            let policy = bald_performance_policy::estimate::PRODUCTION;
            // Below the early-return threshold and metadata-probe cap,
            // the estimate includes every input. Remove its nominal DSO
            // search allowance before sizing actual first-block storage.
            // Truncated estimates remain conservatively unadjusted.
            let allowance =
                if !POOL_POLICY.is_byte_large(bytes) && inputs.len() <= policy.max_stats() {
                    inputs
                        .iter()
                        .filter(|input| {
                            matches!(input.kind, InputKind::Lib(_) | InputKind::Framework(_))
                                && !input.link_static
                                && !input.whole_archive
                        })
                        .count() as u64
                        * policy.nominal_library_bytes()
                } else {
                    0
                };
            let bytes = bytes.saturating_sub(allowance);
            POOL_POLICY.is_small_link(bytes)
                || bytes <= (workers as u64).saturating_mul(FIRST_BLOCK as u64)
        })
    {
        bald_input_storage::CompactArenaSeed::reserve_with_block(
            storage.clone(),
            workers,
            FIRST_BLOCK,
        )
    } else {
        None
    }
}

#[inline]
pub fn compact_wide_arena(
    input_count: usize,
    estimate: InputEstimate,
    expansion_workers: usize,
) -> bool {
    MEMORY_POLICY.compact_wide_arena(
        input_count,
        estimate
            .bytes
            .is_some_and(|bytes| POOL_POLICY.is_small_link(bytes)),
        expansion_workers,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the link's inputs, its output and the shape of the write stay explicit"
)]
pub fn start_layout_prepopulate(
    inputs: &[Input<'_>],
    primed: Option<&PrimedSizes>,
    output_transaction: &bald_output_io::OutputTransaction,
    output: &std::path::Path,
    relocatable: bool,
    gc_sections: bool,
    link_workers: usize,
    strip_debug: bool,
) -> Result<Option<LayoutPrepopulate>> {
    if !cfg!(target_os = "linux") || relocatable {
        return Ok(None);
    }
    // A large existing output supplies a concrete page estimate even when
    // a few archives hide the link's scale from command-line shape heuristics.
    // Section GC does not change that: unprepared pages leave the write's
    // faulting workers contending on the file's dirty-page lock. A link of
    // few inputs has little input mapping for this advice to delay, so a
    // smaller existing output starts early too; with hundreds of inputs it
    // slows input loading more than it saves.
    if let Ok(metadata) = std::fs::symlink_metadata(output)
        && ((inputs.len() >= 64 && metadata.len() >= 512 << 20)
            || (inputs.len() < 256 && metadata.len() >= 32 << 20))
    {
        let len = usize::try_from(metadata.len().min(8 << 30)).unwrap_or(usize::MAX & !4095);
        let workers = if len < 512 << 20 { 4 } else { 16 };
        if let Some(prepared) = LayoutPrepopulate::start(
            output_transaction.staging(),
            output,
            (len, len),
            workers,
            false,
        )? {
            return Ok(Some(prepared));
        }
    }
    let (mib, held_mib) =
        if let Some(route) = compact_layout_prepopulate_mib(inputs, primed, gc_sections) {
            route
        } else {
            // Starting early reserves disk space and adds faulting traffic to
            // every phase. It pays when a long many-object layout can hide
            // the faults of a substantial output. Rust compiler-driver links
            // put their runtime and standard-library archives at the command
            // tail, so the final inputs say more about the output work than
            // the first ones do.
            // Only a positive endpoint gate pays to price the middle.
            let mut head_input_bytes = 0u64;
            if let Some(total_input_bytes) =
                MEMORY_POLICY.layout_prepopulate_input_bytes(inputs.len(), |index| {
                    let bytes = input_size_estimate(primed, &inputs[index]);
                    if MEMORY_POLICY.giant_head_sample(index) {
                        head_input_bytes = head_input_bytes.saturating_add(bytes);
                    }
                    bytes
                })
            {
                let mib = MEMORY_POLICY.layout_prepopulate_mib_for_shape(
                    inputs.len(),
                    total_input_bytes,
                    head_input_bytes,
                );
                (mib, None)
            } else {
                let Some(mib) = gc_sections
                    .then(|| moderate_gc_prepopulate_mib(inputs, primed))
                    .flatten()
                else {
                    return Ok(None);
                };
                (mib, None)
            }
        };
    // Large predicted mappings spend otherwise-idle layout cores prefaulting
    // more of the output. Smaller links retain the established width.
    let prepopulate_workers = MEMORY_POLICY.prepopulate_workers(mib, link_workers);
    let len = mib << 20;
    // Without GC, COMDAT dedup prices the live input before resolution, and
    // the reservation settles there: until then, prepare only a quarter. A
    // command-line estimate can overshoot its image fourfold (libmergedlo
    // release: 768 MiB for 190 MB), and preparing the excess slowed input
    // loading on a 24-core host from 25 to 150 ms. Giant reservations sit
    // below their images and keep preparing: held, Chrome's debug link
    // wrote 90 ms later.
    let hold = if gc_sections || len >= bald_output_populate::GROWABLE_MIN {
        MEMORY_POLICY.prepopulate_hold(len)
    } else {
        len / 4
    };
    let held = (len, held_mib.map_or(hold, |mib| mib << 20));
    let prepared = LayoutPrepopulate::start(
        output_transaction.staging(),
        output,
        held,
        prepopulate_workers,
        !strip_debug,
    )?;
    if let Some(prepared) = &prepared
        && held.1 == len
        && let Some(hold) = MEMORY_POLICY.fast_prepopulate_hold(len, gc_sections)
    {
        prepared.hold_while_fast(hold);
    }
    Ok(prepared)
}

/// A small command can still hide a substantial output behind either Rust's
/// many GC-able rlibs or a few enormous C++ archives. These shapes need much
/// tighter reservations than the giant-output route's 512-MiB floor.
fn compact_layout_prepopulate_mib(
    inputs: &[Input<'_>],
    primed: Option<&PrimedSizes>,
    gc_sections: bool,
) -> Option<(usize, Option<usize>)> {
    match MEMORY_POLICY.compact_prepopulate(inputs.len(), gc_sections)? {
        CompactPrepopulateRoute::Gc => {
            let total_bytes = inputs.iter().fold(0u64, |bytes, input| {
                bytes.saturating_add(input_size_estimate(primed, input))
            });
            MEMORY_POLICY
                .compact_gc_prepopulate_mib(inputs.len(), total_bytes)
                .map(|mib| (mib, None))
        }
        route @ (CompactPrepopulateRoute::Archive | CompactPrepopulateRoute::ArchiveWide) => {
            // Non-GC links are much less predictable: restrict this route to
            // explicit large archives, the common winning shape.
            let archive_bytes = inputs.iter().fold(0u64, |bytes, input| {
                let InputKind::File(path) = &input.kind else {
                    return bytes;
                };
                if !std::path::Path::new(path.as_ref())
                    .extension()
                    .is_some_and(|extension| extension == "a")
                {
                    return bytes;
                }
                bytes.saturating_add(
                    std::fs::metadata(path.as_ref())
                        .map(|metadata| metadata.len())
                        .unwrap_or(0),
                )
            });
            if matches!(route, CompactPrepopulateRoute::ArchiveWide) {
                MEMORY_POLICY
                    .compact_archive_wide_prepopulate_mib(archive_bytes)
                    .map(|mib| (mib, None))
                    .or_else(|| {
                        MEMORY_POLICY
                            .held_archive_wide_prepopulate_mib(archive_bytes)
                            .map(|(mib, held)| (mib, Some(held)))
                    })
            } else {
                MEMORY_POLICY
                    .compact_archive_prepopulate_mib(archive_bytes)
                    .map(|mib| (mib, None))
            }
        }
    }
}

/// GC links just above the compact route can still emit 100-140 MiB while
/// missing the giant route's runtime-tail gate. Their direct input volume
/// predicts the output tightly, and their extraction and layout work is long
/// enough to hide a bounded reservation. This is a fallback after both
/// established routes decline, so it cannot resize an already-covered link.
fn moderate_gc_prepopulate_mib(
    inputs: &[Input<'_>],
    primed: Option<&PrimedSizes>,
) -> Option<usize> {
    let input_count = inputs.len();
    let probe = MEMORY_POLICY.moderate_gc_probe(input_count)?;
    let (mut total_input_bytes, head_input_bytes) = match probe {
        ModerateGcProbe::Head {
            inputs: sample_inputs,
            min_bytes,
        } => {
            // Qualifying links have dense direct objects at the front; nearby
            // shapes fail this endpoint without pricing their other inputs.
            let head = inputs
                .iter()
                .take(sample_inputs)
                .fold(0u64, |total, input| {
                    total.saturating_add(input_size_estimate(primed, input))
                });
            if head < min_bytes {
                return None;
            }
            (head, head)
        }
        ModerateGcProbe::Tail {
            inputs: sample_inputs,
            min_bytes,
            max_bytes,
        } => {
            // The giant route already accepts the largest tails; the lower
            // bound keeps this fallback away from sparse-runtime commands.
            let tail = inputs
                .iter()
                .rev()
                .take(sample_inputs)
                .fold(0u64, |total, input| {
                    total.saturating_add(input_size_estimate(primed, input))
                });
            if !(min_bytes..max_bytes).contains(&tail) {
                return None;
            }
            (tail, 0)
        }
    };
    for (index, input) in inputs.iter().enumerate() {
        let already_priced = match probe {
            ModerateGcProbe::Head { inputs, .. } => index < inputs,
            ModerateGcProbe::Tail { inputs, .. } => index >= input_count - inputs,
        };
        if already_priced {
            continue;
        }
        total_input_bytes = total_input_bytes.saturating_add(input_size_estimate(primed, input));
    }
    MEMORY_POLICY.moderate_gc_prepopulate_mib(input_count, total_input_bytes, head_input_bytes)
}

pub fn live_file_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    // Parsing totalled each file's copied sections, so only discarded
    // sections' headers are read here.
    let ahead_on = bald_parallel_write::prefetch_ahead();
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let Some(mask) = discarded[fi].as_deref() else {
                return obj.copied_bytes;
            };
            // Discarded headers are a sparse subset: fetch them ahead.
            let mut dropped = 0;
            for (si, &gone) in mask.iter().enumerate() {
                if ahead_on && mask.get(si + 16) == Some(&true) {
                    obj.prefetch_section_header(si + 16);
                }
                if gone && obj.sec_class.get(si).is_some_and(|c| c.copied()) {
                    dropped += obj.sections[si].sh_size;
                }
            }
            obj.copied_bytes - dropped
        })
        .sum()
}

/// Copied bytes of live sections that no merge can shrink. Unless ICF folds
/// or compression shrinks sections, the output holds at least this many.
/// Like `live_file_section_bytes`, only discarded sections' headers are read.
pub fn live_unmerged_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let unmerged = obj.copied_bytes - obj.merge_bytes;
            let Some(mask) = discarded[fi].as_deref() else {
                return unmerged;
            };
            let dropped: u64 = (mask.iter().enumerate())
                .filter(|&(si, &gone)| gone && obj.sec_class.get(si).is_some_and(|c| c.copied()))
                .map(|(si, _)| &obj.sections[si])
                .filter(|shdr| shdr.sh_flags & bald_elf::SHF_MERGE == 0)
                .map(|shdr| shdr.sh_size)
                .sum();
            unmerged.saturating_sub(dropped)
        })
        .sum()
}

/// Copied bytes of live `.debug_gnu_pubnames`/`.debug_gnu_pubtypes`, which
/// an in-place `--gdb-index` reads from the inputs instead of copying.
pub fn live_gnu_pubnames_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mask = discarded[fi].as_deref();
            (obj.sections.iter().enumerate())
                .filter(|&(si, shdr)| {
                    obj.sec_class.get(si).is_some_and(|c| c.copied())
                        && !mask.is_some_and(|mask| mask.get(si).copied().unwrap_or(false))
                        && bald_layout_bin_names::is_gnu_pubnames_section(obj.section_name(shdr))
                })
                .map(|(_, shdr)| shdr.sh_size)
                .sum::<u64>()
        })
        .sum()
}

pub fn build_primed_route_pool(
    workers: usize,
    empty_checks: bool,
) -> anyhow::Result<rayon::ThreadPool> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .skip_empty_stealers(empty_checks)
        .build()?;
    // Local pools may return from `build` before every worker is ready.
    pool.broadcast(|_| ());
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_riscv_seed_prices_actual_pool_width() {
        for (bytes, workers, compact) in [
            (4 << 20, 1, true),
            (12 << 20, 16, false),
            (12 << 20, 24, true),
            ((12 << 20) + 1, 24, false),
            (12 << 20, 96, true),
            (64 << 20, 96, false),
        ] {
            let storage = bald_input_storage::LinkStorage::new();
            let estimate = InputEstimate {
                bytes: Some(bytes),
                prefer_known_len: false,
                two_direct_files: false,
                small_dynamic_link: false,
            };
            assert_eq!(
                riscv_arena_seed(&storage, &[], estimate, workers).is_some(),
                compact,
                "bytes={bytes}, workers={workers}"
            );
        }
    }
}
