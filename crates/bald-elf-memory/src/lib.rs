use anyhow::Result;
use bald_args_common::{Input, InputKind};
use bald_elf_estimate::{InputEstimate, input_size_estimate};
use bald_input_types::FileRef;
use bald_output_io::LayoutPrepopulate;
use bald_output_policy::memory::CompactPrepopulateRoute;
use bald_output_policy::memory::ModerateGcProbe;
use bald_output_policy::memory::PRODUCTION as MEMORY_POLICY;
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

pub fn start_layout_prepopulate(
    inputs: &[Input<'_>],
    output: &std::path::Path,
    relocatable: bool,
    gc_sections: bool,
    link_workers: usize,
    strip_debug: bool,
) -> Result<(Option<LayoutPrepopulate>, bool)> {
    if !cfg!(target_os = "linux") || relocatable {
        return Ok((None, false));
    }
    // A large existing output supplies a concrete page estimate even when
    // a few archives hide the link's scale from command-line shape heuristics.
    // Section GC does not change that: Chrome's GC links otherwise reached
    // the write with every page unprepared, and faulting workers contended
    // on the file's dirty-page lock (arm64 release 5% slower). A link of few
    // inputs has little input mapping for this advice to delay, so a smaller
    // existing output starts early too (Godot release: 9% faster); with
    // hundreds of inputs it slowed input loading more than it saved.
    if let Ok(metadata) = std::fs::symlink_metadata(output)
        && ((inputs.len() >= 64 && metadata.len() >= 512 << 20)
            || (inputs.len() < 256 && metadata.len() >= 32 << 20))
    {
        let len = usize::try_from(metadata.len().min(8 << 30)).unwrap_or(usize::MAX & !4095);
        let workers = if len < 512 << 20 { 4 } else { 16 };
        if let Some(prepared) = LayoutPrepopulate::start(output, len, workers, false)? {
            return Ok((Some(prepared), false));
        }
    }
    let mib = if let Some(mib) = compact_layout_prepopulate_mib(inputs, gc_sections) {
        mib
    } else {
        // Starting early reserves disk space and adds faulting traffic to
        // every phase. It pays when a long many-object layout can hide
        // the faults of a substantial output. Rust compiler-driver links
        // put their runtime and standard-library archives at the command
        // tail, so the final 96 inputs distinguish the applications with
        // enough output work far better than the old first-64 sample.
        // Only a positive endpoint gate pays to price the middle.
        let mut head_input_bytes = 0u64;
        if let Some(total_input_bytes) =
            MEMORY_POLICY.layout_prepopulate_input_bytes(inputs.len(), |index| {
                let bytes = input_size_estimate(&inputs[index]);
                if MEMORY_POLICY.giant_head_sample(index) {
                    head_input_bytes = head_input_bytes.saturating_add(bytes);
                }
                bytes
            })
        {
            MEMORY_POLICY.layout_prepopulate_mib_for_shape(
                inputs.len(),
                total_input_bytes,
                head_input_bytes,
            )
        } else {
            let Some(mib) = gc_sections
                .then(|| moderate_gc_prepopulate_mib(inputs))
                .flatten()
            else {
                return Ok((None, false));
            };
            mib
        }
    };
    // At this point the predicted mapping is large enough that output-order
    // copying no longer resembles archive-order input access. Disable input
    // readahead, and spend otherwise-idle layout cores prefaulting more of the
    // output. Smaller links retain the established paging and width choices.
    let streaming_write = MEMORY_POLICY.streaming_prepopulate(mib);
    let prepopulate_workers = MEMORY_POLICY.prepopulate_workers(mib, link_workers);
    let prepared = LayoutPrepopulate::start(output, mib << 20, prepopulate_workers, !strip_debug)?;
    let random_mmap_input = streaming_write
        && prepared
            .as_ref()
            .is_some_and(LayoutPrepopulate::streaming_supported);
    Ok((prepared, random_mmap_input))
}

/// A small command can still hide a substantial output behind either Rust's
/// many GC-able rlibs or a few enormous C++ archives. These shapes need much
/// tighter reservations than the giant-output route's 512-MiB floor.
pub fn compact_layout_prepopulate_mib(inputs: &[Input<'_>], gc_sections: bool) -> Option<usize> {
    match MEMORY_POLICY.compact_prepopulate(inputs.len(), gc_sections)? {
        CompactPrepopulateRoute::Gc => {
            let total_bytes = inputs.iter().fold(0u64, |bytes, input| {
                bytes.saturating_add(input_size_estimate(input))
            });
            MEMORY_POLICY.compact_gc_prepopulate_mib(inputs.len(), total_bytes)
        }
        CompactPrepopulateRoute::Archive => {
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
            MEMORY_POLICY.compact_archive_prepopulate_mib(archive_bytes)
        }
    }
}

/// GC links just above the compact route can still emit 100-140 MiB while
/// missing the giant route's runtime-tail gate. The restored application
/// corpus has five such links: their direct input volume predicts the output
/// tightly, and their extraction/layout work is long enough to hide a bounded
/// reservation. Keep this as a fallback after both established routes decline
/// so it cannot resize an already-covered population.
pub fn moderate_gc_prepopulate_mib(inputs: &[Input<'_>]) -> Option<usize> {
    let input_count = inputs.len();
    let probe = MEMORY_POLICY.moderate_gc_probe(input_count)?;
    let (mut total_input_bytes, head_input_bytes) = match probe {
        ModerateGcProbe::Head {
            inputs: sample_inputs,
            min_bytes,
        } => {
            // The four compact misses have dense direct objects at the front;
            // nearby Delta/Kondo-sized links fail this endpoint without pricing
            // their remaining inputs.
            let head = inputs
                .iter()
                .take(sample_inputs)
                .fold(0u64, |total, input| {
                    total.saturating_add(input_size_estimate(input))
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
            // The established giant route already accepts tails of 128 MiB or
            // more. Fnm sits immediately below it; a 112-MiB lower bound keeps
            // this fallback away from sparse-runtime commands.
            let tail = inputs
                .iter()
                .rev()
                .take(sample_inputs)
                .fold(0u64, |total, input| {
                    total.saturating_add(input_size_estimate(input))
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
        total_input_bytes = total_input_bytes.saturating_add(input_size_estimate(input));
    }
    MEMORY_POLICY.moderate_gc_prepopulate_mib(input_count, total_input_bytes, head_input_bytes)
}

pub fn live_file_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let discarded = discarded[fi].as_deref();
            obj.sections
                .iter()
                .enumerate()
                .filter(|(si, _)| {
                    !discarded.is_some_and(|mask| mask.get(*si).copied().unwrap_or(false))
                })
                .filter(|(_, shdr)| {
                    !matches!(
                        shdr.sh_type,
                        bald_elf::SHT_NULL
                            | bald_elf::SHT_NOBITS
                            | bald_elf::SHT_SYMTAB
                            | bald_elf::SHT_STRTAB
                            | bald_elf::SHT_REL
                            | bald_elf::SHT_RELA
                            | bald_elf::SHT_CREL
                            | bald_elf::SHT_GROUP
                            | bald_elf::SHT_SYMTAB_SHNDX
                            | bald_elf::SHT_LLVM_ADDRSIG
                    )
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
