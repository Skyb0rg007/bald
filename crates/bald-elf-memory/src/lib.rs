use anyhow::Result;
use bald_args_common::{Input, InputKind};
use bald_elf_estimate::{InputEstimate, PrimedSizes, input_size_estimate};
#[cfg(test)]
use bald_input_arena_seed::riscv_arena_seed;
use bald_input_types::FileRef;
use bald_output_policy::memory::{
    CompactPrepopulateRoute, ModerateGcProbe, PRODUCTION as MEMORY_POLICY,
};
use bald_output_prepopulate::preparation::LayoutPrepopulate;
use bald_pool_policy::PRODUCTION as POOL_POLICY;
use rayon::prelude::*;

/// Many input mappings take the process's mmap write lock; concurrent
/// output faults need its read lock. Compact hosts leave that phase alone
/// and hide output preparation under the later extraction and layout.
pub fn defer_layout_prepopulate(inputs: usize) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if inputs < 1024 || bald_pool_topology::linux_hybrid_host() {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        MEMORY_POLICY.defer_layout_prepopulate(
            inputs,
            topology
                .logical_cpus()
                .max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
            topology.logical_per_core(),
            topology.performance_cores(),
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = inputs;
        false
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
    estimated_input_bytes: Option<u64>,
    output_transaction: &bald_output_io::OutputTransaction,
    output: &std::path::Path,
    relocatable: bool,
    gc_sections: bool,
    link_workers: usize,
    strip_debug: bool,
    early_liveness: bool,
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
        if let Some(prepared) = start_scheduled_preparation(
            output_transaction,
            output,
            (len, len),
            workers,
            false,
            link_workers,
        )? {
            return Ok(Some(prepared));
        }
    }
    // Reuse the startup estimate before pricing the many-input endpoints.
    // Tiny links cannot hide useful work under a large output reservation;
    // keep the compact-input routes and concrete existing-output advice.
    if inputs.len() >= 200 && estimated_input_bytes.is_some_and(|bytes| bytes <= 4 << 20) {
        return Ok(None);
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
    let mut held = (len, held_mib.map_or(hold, |mib| mib << 20));
    if let Some(bound) = compact_output_hold(len, output, early_liveness) {
        held.1 = held.1.min(bound);
    }
    let prepared = start_scheduled_preparation(
        output_transaction,
        output,
        held,
        prepopulate_workers,
        !strip_debug,
        link_workers,
    )?;
    if let Some(prepared) = &prepared
        && held.1 == len
        && let Some(hold) = MEMORY_POLICY.fast_prepopulate_hold(len, gc_sections)
    {
        prepared.hold_while_fast(hold);
    }
    Ok(prepared)
}

/// Bound unpriced output faults on compact disk-backed links. Existing
/// settle_at calls release the budget after COMDAT selection or section GC.
/// Worker counts, reservation safety and growth requests are unchanged.
fn compact_output_hold(
    len: usize,
    output: &std::path::Path,
    early_liveness: bool,
) -> Option<usize> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if len < 1 << 30 {
            return None;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        let bound = MEMORY_POLICY.speculative_output_hold(
            len,
            topology
                .logical_cpus()
                .max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
            topology.logical_per_core(),
            topology.performance_cores(),
            early_liveness,
        )?;
        // Leave unrepresented topology classes before probing the filesystem.
        // Existing output paths retain their adaptive preparation holds.
        if bald_pool_topology::linux_hybrid_host() || std::fs::symlink_metadata(output).is_ok() {
            return None;
        }
        // tmpfs has a separately measured preparation route. A fresh working
        // file lives in this directory even when the final spelling is a link.
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let directory = std::fs::File::open(parent).ok()?;
        bald_output_prepopulate::prepopulate_supported_on_file_system(&directory).then_some(bound)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (len, output, early_liveness);
        None
    }
}

fn start_scheduled_preparation(
    transaction: &bald_output_io::OutputTransaction,
    output: &std::path::Path,
    span: (usize, usize),
    workers: usize,
    allow_tmpfs: bool,
    foreground: usize,
) -> Result<Option<LayoutPrepopulate>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let workers = smt_preparation_workers(workers, foreground, span.0);
    let deferred = defer_output_until_inputs(foreground);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if background_staging(foreground, output) {
        return LayoutPrepopulate::start_background(
            transaction.staging(),
            output,
            span,
            workers,
            allow_tmpfs,
            deferred,
        );
    }
    let start = if deferred {
        LayoutPrepopulate::start_deferred
    } else {
        LayoutPrepopulate::start
    };
    start(transaction.staging(), output, span, workers, allow_tmpfs)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn smt_preparation_workers(workers: usize, foreground: usize, bytes: usize) -> usize {
    if workers <= 4 || foreground != 16 || bytes < 512 << 20 {
        return workers;
    }
    let topology = bald_pool_topology::TopologySnapshot::current();
    let host = (
        topology.logical_cpus(),
        topology.logical_per_core(),
        topology.performance_cores(),
    );
    let full = host == (32, 2, None)
        && !bald_pool_topology::linux_hybrid_host()
        && bald_pool_topology::affinity_topology() == Some((32, 16));
    MEMORY_POLICY.smt_prepopulate_workers(workers, foreground, bytes, host, full)
}

fn defer_output_until_inputs(foreground: usize) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if bald_pool_topology::linux_hybrid_host() {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        let available = topology.logical_cpus();
        let inherited = bald_pool_topology::inherited_cpus().map_or(available, <[usize]>::len);
        MEMORY_POLICY.defer_output_until_inputs(
            foreground,
            available,
            inherited.max(available),
            topology.logical_per_core(),
            topology.performance_cores(),
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = foreground;
        false
    }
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
                .filter(|shdr| shdr.sh_flags & bald_elf_types::SHF_MERGE == 0)
                .map(|shdr| shdr.sh_size)
                .sum();
            unmerged.saturating_sub(dropped)
        })
        .sum()
}

/// Live copied bytes, less GNU pubnames when `--gdb-index` omits them.
pub fn live_output_bytes(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    omit_pubnames: bool,
) -> u64 {
    let pubnames = omit_pubnames.then(|| live_gnu_pubnames_bytes(files, discarded));
    live_file_section_bytes(files, discarded) - pubnames.unwrap_or(0)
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
    let pool = bald_execution::build(
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .skip_empty_stealers(empty_checks),
    )?;
    // Local pools may return from `build` before every worker is ready.
    pool.broadcast(|_| ());
    Ok(pool)
}

// Startup changes only the measured compact resource class; other policies stay synchronous.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn background_staging(foreground: usize, output: &std::path::Path) -> bool {
    if foreground != 8 || rayon::current_thread_index().is_none() || bald_execution::embedded() {
        return false;
    }
    let topology = bald_pool_topology::TopologySnapshot::current();
    if (
        topology.logical_cpus(),
        topology.logical_per_core(),
        topology.performance_cores(),
    ) != (8, 1, None)
    {
        return false;
    }
    let Some(bytes) = std::fs::symlink_metadata(output)
        .ok()
        .filter(|metadata| metadata.is_file())
        .and_then(|metadata| usize::try_from(metadata.len()).ok())
    else {
        return false;
    };
    background_class(
        foreground,
        bytes,
        (
            topology.logical_cpus(),
            topology.logical_per_core(),
            topology.performance_cores(),
        ),
        bald_pool_topology::inherited_cpus().map_or_else(
            || bald_pool_topology::affinity_topology().map(|(n, _)| n),
            |cpus| Some(cpus.len()),
        ),
        bald_pool_topology::cache::shared_last_level_bytes(),
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn background_class(
    foreground: usize,
    bytes: usize,
    host: (usize, usize, Option<usize>),
    inherited: Option<usize>,
    cache: Option<usize>,
) -> bool {
    foreground == 8
        && (128 << 20..512 << 20).contains(&bytes)
        && host == (8, 1, None)
        && inherited == Some(8)
        && cache.is_some_and(|n| (16 << 20..=32 << 20).contains(&n))
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn background_staging_preserves_other_resource_classes() {
        let class = super::background_class;
        for bytes in [128 << 20, (512 << 20) - 1] {
            assert!(class(8, bytes, (8, 1, None), Some(8), Some(16 << 20)));
        }
        for bytes in [0, (128 << 20) - 1, 512 << 20, 2 << 30] {
            assert!(!class(8, bytes, (8, 1, None), Some(8), Some(16 << 20)));
        }
        for workers in [1, 2, 4, 6, 16, 32] {
            assert!(!class(
                workers,
                128 << 20,
                (8, 1, None),
                Some(8),
                Some(16 << 20)
            ));
        }
        for host in [(4, 1, None), (16, 1, None), (8, 2, None), (8, 1, Some(8))] {
            assert!(!class(8, 128 << 20, host, Some(8), Some(16 << 20)));
        }
        for inherited in [None, Some(4), Some(16), Some(32)] {
            assert!(!class(
                8,
                128 << 20,
                (8, 1, None),
                inherited,
                Some(16 << 20)
            ));
        }
        for cache in [None, Some(8 << 20), Some(64 << 20), Some(96 << 20)] {
            assert!(!class(8, 128 << 20, (8, 1, None), Some(8), cache));
        }
    }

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
    #[test]
    fn an_existing_output_path_keeps_its_preparation_policy() {
        let existing = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(existing.is_file());
        assert_eq!(compact_output_hold(1 << 30, &existing, true), None);
    }
}
